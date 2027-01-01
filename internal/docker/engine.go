package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
)

// The engine is contacted only over the root-owned Unix socket. In particular,
// DOCKER_HOST, HTTP_PROXY and login contexts must have no effect on this client.
type engine struct{ client *http.Client }

func connect() engine {
	return engine{client: &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			st, e := os.Lstat(engineSocket)
			if e != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0007 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
				return nil, os.ErrPermission
			}
			c, e := local.Dial(ctx, engineSocket)
			if e == nil && local.PeerUID(c) != 0 {
				c.Close()
				return nil, os.ErrPermission
			}
			return c, e
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

var errEngine = errors.New("Docker 引擎不可用，请检查 docker.service 和 Debian 安装包")
var errEndpoint = errors.New("无法确认 Docker 引擎返回的结果，请刷新后检查日志")

func (e engine) request(ctx context.Context, timeout time.Duration, method, route string, body io.Reader, kind string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, "http://docker"+version+route, body)
	if err != nil {
		return nil, errBad
	}
	if kind != "" {
		r.Header.Set("Content-Type", kind)
	}
	resp, err := e.client.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errEngine
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200, 201, 204, 304:
	case 409:
		return nil, errors.New("对象正在使用，或名称、端口发生冲突。请刷新后核对依赖")
	case 404:
		return nil, ErrChanged
	default:
		return nil, fmt.Errorf("Docker 引擎返回 %d，请检查服务日志和容器配置", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errEndpoint
	}
	return data, nil
}
func (e engine) do(ctx context.Context, method, route string, payload, out any) error {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	timeout := 25 * time.Second
	if method == "GET" {
		timeout = 9 * time.Second
	}
	b, err := e.request(ctx, timeout, method, route, body, "application/json", 12<<20)
	if err != nil {
		return err
	}
	if out != nil && json.Unmarshal(b, out) != nil {
		return errEndpoint
	}
	return nil
}

type inventory struct {
	Images []struct {
		ID                    string
		RepoTags, RepoDigests []string
		Size, Created         int64
	}
	Containers []struct {
		ID, Image, ImageID, State, Status string
		Names                             []string
		Labels                            map[string]string
	}
}

func (e engine) inventory(ctx context.Context) (inventory, error) {
	var list inventory
	if err := e.do(ctx, "GET", "/images/json", nil, &list.Images); err != nil {
		return list, err
	}
	if err := e.do(ctx, "GET", "/containers/json?all=1", nil, &list.Containers); err != nil {
		return list, err
	}
	if len(list.Images) > 4096 || len(list.Containers) > 4096 {
		return list, errEndpoint
	}
	return list, nil
}
func (e engine) image(ctx context.Context, id string) (Details, error) {
	var im struct {
		OS, Architecture, ID string
		Config               struct {
			Volumes, ExposedPorts map[string]json.RawMessage
		}
	}
	if !imageID(id) {
		return Details{}, errBad
	}
	if err := e.do(ctx, "GET", "/images/"+id+"/json", nil, &im); err != nil {
		return Details{}, err
	}
	if im.ID != id || im.OS != "linux" {
		return Details{}, errors.New("需要本机 Linux 镜像")
	}
	d := Details{OS: im.OS, Arch: im.Architecture}
	for k := range im.Config.Volumes {
		d.Mounts = append(d.Mounts, k)
	}
	for k := range im.Config.ExposedPorts {
		d.Ports = append(d.Ports, k)
	}
	slices.Sort(d.Mounts)
	slices.Sort(d.Ports)
	return d, nil
}
func (e engine) check(ctx context.Context, id, marker string) error {
	if !validID.MatchString(id) || marker == "" {
		return ErrChanged
	}
	var result struct {
		ID     string
		Config struct{ Labels map[string]string }
	}
	if err := e.do(ctx, "GET", "/containers/"+id+"/json", nil, &result); err != nil {
		return err
	}
	if result.ID != id || result.Config.Labels[label] != marker {
		return ErrChanged
	}
	return nil
}

func createPayload(s Spec, marker string, paths []string) map[string]any {
	exposed := map[string]struct{}{}
	mappings := map[string][]map[string]string{}
	for _, p := range s.Ports {
		addr := "127.0.0.1"
		if p.LAN {
			addr = "0.0.0.0"
		}
		exposed[p.key()] = struct{}{}
		mappings[p.key()] = append(mappings[p.key()], map[string]string{"HostIp": addr, "HostPort": strconv.Itoa(p.Host)})
	}
	var mounts []map[string]any
	for i, m := range s.Mounts {
		mounts = append(mounts, map[string]any{"Type": "bind", "Source": paths[i], "Target": m.Target, "ReadOnly": m.ReadOnly, "BindOptions": map[string]any{"Propagation": "rprivate", "NonRecursive": true, "CreateMountpoint": false}})
	}
	return map[string]any{
		"Image": s.Image, "Labels": map[string]string{label: marker},
		"Env": s.Env, "Cmd": s.Args, "User": fmt.Sprintf("%d:%d", s.UID, s.UID),
		"ExposedPorts": exposed, "NetworkDisabled": s.Network == "none",
		"HostConfig": map[string]any{
			"NetworkMode": s.Network, "PortBindings": mappings, "Mounts": mounts,
			"ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"PidsLimit": 256, "NanoCpus": int64(s.CPU) * 1e9, "Memory": int64(s.Memory) << 20,
			"MemorySwap": int64(s.Memory) << 20, "ShmSize": int64(32) << 20,
			"Tmpfs":         map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=32m,mode=1777"},
			"RestartPolicy": map[string]any{"Name": "no"},
			"LogConfig":     map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "4m", "max-file": "3"}},
		},
	}
}
func (e engine) create(ctx context.Context, s Spec, marker string, paths []string) (string, error) {
	var out struct{ ID string }
	if err := e.do(ctx, "POST", "/containers/create?name=zslm-"+s.Name, createPayload(s, marker, paths), &out); err != nil {
		return "", err
	}
	if !validID.MatchString(out.ID) {
		return "", errEndpoint
	}
	return out.ID, nil
}
func (e engine) logs(ctx context.Context, id string) (string, error) {
	if !validID.MatchString(id) {
		return "", errBad
	}
	raw, err := e.request(ctx, 9*time.Second, "GET", "/containers/"+id+"/logs?stdout=1&stderr=1&tail=160&timestamps=1", nil, "", 2<<20)
	if err != nil {
		return "", err
	}
	return decodeLogs(raw)
}
func decodeLogs(raw []byte) (string, error) {
	// Non-TTY Engine log frames contain an 8 byte header. Never return an
	// unbounded binary response or emit its contents into the NAS journal.
	var buf bytes.Buffer
	for len(raw) > 0 {
		if len(raw) < 8 || raw[0] != 1 && raw[0] != 2 || raw[1]|raw[2]|raw[3] != 0 {
			return "", errEndpoint
		}
		n := int(binary.BigEndian.Uint32(raw[4:8]))
		if n < 0 || n > len(raw)-8 {
			return "", errEndpoint
		}
		buf.Write(raw[8 : 8+n])
		raw = raw[8+n:]
	}
	data := buf.Bytes()
	if len(data) > 96<<10 {
		data = data[len(data)-(96<<10):]
	}
	return strings.ToValidUTF8(string(data), "�"), nil
}
func (e engine) load(ctx context.Context, archive io.Reader) error {
	reply, err := e.request(ctx, 25*time.Minute, "POST", "/images/load?quiet=1", archive, "application/x-tar", 1<<20)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(reply))
	ok := false
	for {
		var msg struct {
			Stream, Error string
			ErrorDetail   json.RawMessage
		}
		err := d.Decode(&msg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || msg.Error != "" || len(msg.ErrorDetail) > 0 {
			return errors.New("镜像导入失败，请检查可用空间与引擎日志")
		}
		ok = ok || msg.Stream != ""
	}
	if !ok {
		return errEndpoint
	}
	return nil
}
