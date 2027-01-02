package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const Socket = local.RuntimeDir + "/control.sock"

var ErrUnavailable = errors.New("主机服务暂不可用，请稍后刷新并核对操作结果")

var ErrPowerUnconfirmed = errors.New("电源请求已发出，执行结果未知，请先核对主机状态")

type Client struct {
	http   *http.Client
	socket string
}

func NewClient(socket string) *Client { return &Client{http: local.Client(socket), socket: socket} }

func (c *Client) submit(req *http.Request) (Reply, error) {
	resp, e := c.http.Do(req)
	if e != nil {
		if ctxErr := req.Context().Err(); ctxErr != nil {
			return Reply{}, ctxErr
		}
		return Reply{}, fmt.Errorf("%w: %w", ErrUnavailable, e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return Reply{}, errors.New(strings.TrimSpace(string(b)))
	}
	var result Reply
	if e = secure.Decode(io.LimitReader(resp.Body, 8<<20), &result); e != nil {
		return Reply{}, fmt.Errorf("%w: %w", ErrUnavailable, e)
	}
	return result, nil
}
func (c *Client) Do(ctx context.Context, v Request) (Reply, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return Reply{}, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", "http://local/command", bytes.NewReader(b))
	if e != nil {
		return Reply{}, e
	}
	if v.Op != "power" {
		return c.submit(req)
	}
	// A lost reply after submission is different from a failed dial.
	// Never issue the command a second time. Let the tab verify the boot.
	var sent atomic.Bool
	trace := &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
		if info.Err == nil {
			sent.Store(true)
		}
	}}
	out, err := c.submit(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if sent.Load() && (errors.Is(err, ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return Reply{}, ErrPowerUnconfirmed
	}
	return out, err
}
func (c *Client) Install(ctx context.Context, v VM, iso io.Reader) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", "http://local/install", io.LimitReader(iso, MaxISO+1))
	if e != nil {
		return e
	}
	req.Header.Set("X-VM", base64.RawURLEncoding.EncodeToString(b))
	_, e = c.submit(req)
	return e
}

func (c *Client) InstallAutoTask(ctx context.Context, version, token string, binary io.Reader) (addon.Status, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", "http://local/autotask/install", io.LimitReader(binary, addon.MaxBinary+1))
	if err != nil {
		return addon.Status{}, err
	}
	req.Header.Set("X-Addon-Version", version)
	req.Header.Set("X-Addon-Revision", token)
	result, err := c.submit(req)
	if err != nil {
		return addon.Status{}, err
	}
	if result.AutoTask == nil {
		return addon.Status{}, ErrUnavailable
	}
	return *result.AutoTask, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.reader.Read(p) }

func (c *Client) Console(ctx context.Context, name string) (net.Conn, error) {
	if !model.Name(name) {
		return nil, errors.New("无效名称")
	}
	conn, e := local.Dial(ctx, c.socket)
	if e != nil {
		return nil, e
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	req, _ := http.NewRequest("POST", "http://local/console?name="+name, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "rfb")
	if e = req.Write(conn); e != nil {
		conn.Close()
		return nil, e
	}
	reader := bufio.NewReader(conn)
	resp, e := http.ReadResponse(reader, req)
	if e != nil || resp.StatusCode != 101 {
		conn.Close()
		return nil, errors.New("无法打开控制台，请确认虚拟机正在运行")
	}
	conn.SetDeadline(time.Time{})
	return &bufferedConn{conn, reader}, nil
}

func Handler(api API, uid int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if local.UID(r) != uid || uid < 0 || r.Method != "POST" {
			http.Error(w, "forbidden", 403)
			return
		}
		var result Reply
		var err error
		switch r.URL.Path {
		case "/shop":
			serveStore(w, r, api)
			return
		case "/command":
			var v Request
			if err = secure.Decode(http.MaxBytesReader(w, r.Body, (1<<20)+4096), &v); err == nil {
				result, err = api.Do(r.Context(), v)
				if v.Op != "appliance" && v.Op != "health" && v.Op != "inventory" && v.Op != "monitor" && v.Op != "services" && v.Op != "vms" && v.Action != "status" {
					log.Printf("agent op=%q name=%q action=%q ok=%v", v.Op, v.Name, v.Action, err == nil)
				}
			}
		case "/program/preview":
			backend, ok := api.(appliance.ProgramFiles)
			if !ok {
				err = ErrUnavailable
				break
			}
			var info appliance.ProgramPreview
			info, err = backend.PrepareProgram(r.Context(), r.Header.Get("X-Program-Owner"), r.Header.Get("Content-Type"), http.MaxBytesReader(w, r.Body, appliance.MaxProgramUpload))
			result.ProgramPreview = &info
		case "/autotask/install":
			backend, ok := api.(addon.Installer)
			if !ok {
				err = ErrUnavailable
				break
			}
			var st addon.Status
			st, err = backend.InstallAutoTask(r.Context(), r.Header.Get("X-Addon-Version"), r.Header.Get("X-Addon-Revision"), http.MaxBytesReader(w, r.Body, addon.MaxBinary+1))
			log.Printf("agent install AutoTask ok=%v", err == nil)
			result.AutoTask = &st
		case "/install":
			var v VM
			b, e := base64.RawURLEncoding.DecodeString(r.Header.Get("X-VM"))
			if e != nil {
				err = e
				break
			}
			if err = secure.Decode(bytes.NewReader(b), &v); err == nil {
				err = api.Install(r.Context(), v, http.MaxBytesReader(w, r.Body, MaxISO+1))
				log.Printf("install vm=%q ok=%v", v.Name, err == nil)
			}
		case "/console":
			if r.Header.Get("Upgrade") != "rfb" {
				http.Error(w, "upgrade required", 400)
				return
			}
			server, e := api.Console(r.Context(), r.URL.Query().Get("name"))
			if e != nil {
				err = e
				break
			}
			defer server.Close()
			client, buf, e := http.NewResponseController(w).Hijack()
			if e != nil {
				return
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(4 * time.Hour))
			server.SetDeadline(time.Now().Add(4 * time.Hour))
			if _, e = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: rfb\r\n\r\n"); e != nil || buf.Flush() != nil {
				return
			}
			end := make(chan struct{}, 2)
			go func() { io.Copy(server, buf.Reader); end <- struct{}{} }()
			go func() { io.Copy(client, server); end <- struct{}{} }()
			<-end
			return
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	})
}
