// Package docker exposes a narrow set of Docker Engine operations to the
// privileged local host service. No Docker socket or arbitrary daemon payload
// crosses the web boundary. Pulling an image never starts a container.
package docker

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

const (
	engineSocket = "/run/docker.sock"
	version      = "/v1.45"
	pullProgram  = "/usr/bin/skopeo"
	pullSocket   = "/run/zslm-nas-agent/docker-pull.sock"
	Account      = "zslm-nas-pull"
	Unit         = "zslm-nas-pull.service"
	cache        = "/var/cache/zslm-nas-pull"
	label        = "org.zslm.nas.instance"
)

type Request struct {
	Sources    []string `json:"sources,omitempty"`
	Registry   string   `json:"registry,omitempty"`
	Repository string   `json:"repository,omitempty"`
	Tag        string   `json:"tag,omitempty"`
	Digest     string   `json:"digest,omitempty"`
	ID         string   `json:"id,omitempty"`
	Create     *Spec    `json:"create,omitempty"`
}

type Spec struct {
	Name    string   `json:"name"`
	Image   string   `json:"image"`
	CPU     int      `json:"cpu"`
	Memory  int      `json:"memory"`
	UID     int      `json:"uid"`
	Network string   `json:"network"`
	Ports   []Port   `json:"ports,omitempty"`
	Env     []string `json:"env,omitempty"`
	Args    []string `json:"args,omitempty"`
	Mounts  []Mount  `json:"mounts,omitempty"`
}
type Port struct {
	Host     int    `json:"host"`
	Guest    int    `json:"guest"`
	Protocol string `json:"protocol"`
	LAN      bool   `json:"lan"`
}
type Mount struct {
	Pool     string `json:"pool"`
	Name     string `json:"name"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"readOnly"`
}
type Volume struct {
	Pool  string `json:"pool"`
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	InUse string `json:"inUse,omitempty"`
}
type Image struct {
	ID      string   `json:"id"`
	Tags    []string `json:"tags"`
	Digests []string `json:"digests,omitempty"`
	Bytes   int64    `json:"bytes"`
	Created int64    `json:"created"`
	InUse   bool     `json:"inUse"`
}
type Container struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	State   string  `json:"state"`
	Status  string  `json:"status"`
	Image   string  `json:"image"`
	Managed bool    `json:"managed"`
	Auto    bool    `json:"auto,omitempty"`
	CPU     int     `json:"cpu,omitempty"`
	Memory  int     `json:"memory,omitempty"`
	Network string  `json:"network,omitempty"`
	Ports   []Port  `json:"ports,omitempty"`
	Mounts  []Mount `json:"mounts,omitempty"`
}
type Progress struct {
	ID       string    `json:"id"`
	Ref      string    `json:"ref"`
	Stage    string    `json:"stage"`
	Bytes    int64     `json:"bytes"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	Message  string    `json:"message,omitempty"`
	Active   bool      `json:"active"`
}
type Storage struct {
	Busy      bool                   `json:"busy,omitempty"`
	Space     *appliance.SystemSpace `json:"space,omitempty"`
	Removing  bool                   `json:"removing,omitempty"`
	Pool      string                 `json:"pool"`
	Target    string                 `json:"target"`
	Token     string                 `json:"token"`
	Ready     bool                   `json:"ready"`
	Warning   string                 `json:"warning,omitempty"`
	Driver    string                 `json:"driver,omitempty"`
	Libraries []string               `json:"libraries,omitempty"`
}
type Status struct {
	Storage    *Storage    `json:"storage,omitempty"`
	Installed  bool        `json:"installed"`
	Running    bool        `json:"running"`
	Fetch      bool        `json:"fetch"`
	Version    string      `json:"version,omitempty"`
	Notice     string      `json:"notice,omitempty"`
	Sources    []string    `json:"sources"`
	Locked     int         `json:"locked"`
	Images     []Image     `json:"images"`
	Containers []Container `json:"containers"`
	Pools      []string    `json:"pools,omitempty"`
	Volumes    []Volume    `json:"volumes,omitempty"`
	Jobs       []Progress  `json:"jobs,omitempty"`
	Logs       string      `json:"logs,omitempty"`
	Details    *Details    `json:"details,omitempty"`
	Usage      *Usage      `json:"usage,omitempty"`
	Token      string      `json:"token"`
}
type Details struct {
	OS     string   `json:"os"`
	Arch   string   `json:"arch"`
	Mounts []string `json:"mounts,omitempty"`
	Ports  []string `json:"ports,omitempty"`
}

var (
	defaults   = []string{"docker.io", "ghcr.io", "quay.io", "registry.k8s.io"}
	validID    = regexp.MustCompile("^[a-f0-9]{64}$")
	part       = regexp.MustCompile("^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$")
	tag        = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")
	envKey     = regexp.MustCompile("^[A-Za-z_][A-Za-z_0-9]{0,63}$")
	name       = regexp.MustCompile("^[a-z][a-z0-9-]{0,39}$")
	guestDir   = regexp.MustCompile("^(/[a-zA-Z0-9_.-]+)+$")
	errBad     = errors.New("Docker 操作参数无效")
	ErrChanged = errors.New("Docker 状态已变化，请刷新后重试")
)

func imageID(v string) bool { return strings.HasPrefix(v, "sha256:") && validID.MatchString(v[7:]) }
func validateSource(s string) bool {
	if len(s) > 253 || strings.ToLower(s) != s || !strings.ContainsAny(s, ".:") {
		return false
	}
	host := s
	if strings.Contains(s, ":") {
		h, p, e := net.SplitHostPort(s)
		if e != nil || !netcfg.Port(p) || p == "443" || p == "80" || p == "22" {
			return false
		}
		host = h
		if net.JoinHostPort(h, p) != s {
			return false
		}
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		return ip.Is4() && ip.String() == host && (netcfg.Public(ip) || ip.IsPrivate())
	}
	return netcfg.Name(host) && strings.Contains(host, ".") && !strings.HasSuffix(host, ".localhost")
}
func registries(custom []string) ([]string, error) {
	if len(custom) > 16 {
		return nil, errors.New("最多添加 16 个 Docker 仓库")
	}
	list := slices.Clone(defaults)
	for _, s := range custom {
		if !validateSource(s) || slices.Contains(list, s) {
			return nil, errors.New("仓库请填写不重复的 HTTPS 主机名或 IPv4，可附带端口。无需协议或路径")
		}
		list = append(list, s)
	}
	return list, nil
}
func (r Request) reference(sources []string) (ref string, err error) {
	if !slices.Contains(sources, r.Registry) || !validateSource(r.Registry) || len(r.Repository) > 190 || len(r.Registry)+len(r.Repository) > 250 || !tag.MatchString(r.Tag) {
		return "", errors.New("请选择已登记的源，填写小写镜像路径和版本标签")
	}
	for _, s := range strings.Split(r.Repository, "/") {
		if !part.MatchString(s) {
			return "", errBad
		}
	}
	repo := r.Repository
	if r.Registry == "docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	if r.Digest != "" && !imageID(r.Digest) {
		return "", errors.New("镜像摘要格式应为 sha256 加 64 位小写十六进制")
	}
	return r.Registry + "/" + repo + ":" + r.Tag, nil
}
func (r Request) source(ref string) string {
	if r.Digest == "" {
		return ref
	}
	return strings.TrimSuffix(ref, ":"+r.Tag) + "@" + r.Digest
}
func (r Request) narrowed(action string) bool {
	switch action {
	case "pull":
		return r.Create == nil && r.ID == "" && len(r.Sources) == 0
	case "sources":
		return r.Create == nil && r.ID == "" && r.Registry+r.Repository+r.Tag+r.Digest == ""
	case "create":
		return r.Create != nil && r.ID == "" && len(r.Sources) == 0 && r.Registry+r.Repository+r.Tag+r.Digest == ""
	default:
		return r.Create == nil && len(r.Sources) == 0 && r.Registry+r.Repository+r.Tag+r.Digest == ""
	}
}
func (p Port) key() string { return strconv.Itoa(p.Guest) + "/" + p.Protocol }
func (s Spec) validate(ports []int) error {
	if !name.MatchString(s.Name) || !imageID(s.Image) || s.CPU < 1 || s.CPU > 32 || s.Memory < 64 || s.Memory > 65536 || s.Memory%16 != 0 || s.UID < 1000 || s.UID > 65534 {
		return errors.New("检查容器名、镜像、CPU、内存（64 至 65536 MiB，按 16 MiB 分配）和非特权 UID（1000 至 65534）")
	}
	if s.Network != "none" && s.Network != "bridge" || len(s.Ports) > 12 || s.Network == "none" && len(s.Ports) > 0 {
		return errors.New("仅支持无网络或 Docker 网桥，映射端口需要网桥")
	}
	used := map[string]bool{}
	for _, p := range s.Ports {
		k := strconv.Itoa(p.Host) + "/" + p.Protocol
		if p.Protocol != "tcp" && p.Protocol != "udp" || p.Host < 1024 || p.Host > 65535 || p.Guest < 1 || p.Guest > 65535 || slices.Contains(ports, p.Host) || used[k] {
			return errors.New("端口重复、已被管理服务保留或范围无效")
		}
		used[k] = true
	}
	if len(s.Args) > 32 || len(s.Env) > 32 || len(s.Mounts) > 8 {
		return errBad
	}
	for _, v := range append(slices.Clone(s.Args), s.Env...) {
		if len(v) > 512 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return errBad
		}
	}
	seen := map[string]bool{}
	for _, v := range s.Env {
		k, _, ok := strings.Cut(v, "=")
		if !ok || !envKey.MatchString(k) || seen[k] || strings.HasPrefix(k, "LD_") {
			return errors.New("环境变量应为不重复的 NAME=value")
		}
		seen[k] = true
	}
	var paths []string
	for _, m := range s.Mounts {
		if !name.MatchString(m.Name) || !model.Name(m.Pool) || len(m.Target) > 192 || !guestDir.MatchString(m.Target) || path.Clean(m.Target) != m.Target || m.Target == "/" || strings.HasPrefix(m.Target, "/.") {
			return errors.New("需要有效的存储池、专属卷名和容器内绝对路径")
		}
		if slices.Contains([]string{"sys", "run", "tmp", "proc", "dev", "etc", "boot", "bin", "sbin", "lib", "lib64", "usr"}, strings.Split(m.Target, "/")[1]) {
			return errors.New("不能覆盖容器系统目录")
		}
		for _, p := range paths {
			if strings.HasPrefix(p+"/", m.Target+"/") || strings.HasPrefix(m.Target+"/", p+"/") {
				return fmt.Errorf("卷目标 %s 与其他路径重叠", m.Target)
			}
		}
		paths = append(paths, m.Target)
		id := m.Pool + "/" + m.Name
		if seen[id] {
			return errors.New("同一卷不能重复使用")
		}
		seen[id] = true
	}
	return nil
}
