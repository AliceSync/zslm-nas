package link

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Command struct {
	Action string `json:"action"`
	Credentials
}
type Status struct {
	ID        string `json:"id"`
	Server    string `json:"server"`
	Pin       string `json:"pin"`
	Next      string `json:"next"`
	Switch    int64  `json:"switch"`
	Until     int64  `json:"until"`
	DeviceKey string `json:"deviceKey"`
	TokenID   string `json:"tokenId"`
	Standby   string `json:"standby"`
	Address   string `json:"address"`
	Access    string `json:"access"`
	State     string `json:"state"`
	Detail    string `json:"detail"`
	Enabled   bool   `json:"enabled"`
	Since     int64  `json:"since"`
	Error     string `json:"error,omitempty"`
}
type saved struct {
	Credentials
	Enabled   bool
	Staged    string
	Cert, Key []byte
}
type Manager struct {
	control sync.Mutex
	mu      sync.Mutex
	status  Status
	cfg     saved
	cancel  context.CancelFunc
	exited  chan struct{}
	ctx     context.Context
	sock    Socket
	box     cipher.AEAD
	path    string
}

func emptyState() (saved, error) {
	cert, key, e := protocol.SelfSigned(true)
	return saved{Cert: cert, Key: key}, e
}
func newManager(ctx context.Context, dir string, sock Socket) (*Manager, error) {
	keyPath := filepath.Join(dir, "device.key")
	path := filepath.Join(dir, "connection.box")
	key, err := os.ReadFile(keyPath)
	_, check := os.Lstat(path)
	fresh := os.IsNotExist(err) && os.IsNotExist(check)
	if fresh {
		key = make([]byte, 32)
		rand.Read(key)
		if e := secure.CreateOnce(keyPath, key); e != nil {
			return nil, e
		}
	} else if err != nil || check != nil || len(key) != 32 {
		return nil, errors.New("连接凭据不完整，请检查受保护的状态目录")
	}
	for _, f := range []string{keyPath, path} {
		if fresh && f == path {
			continue
		}
		st, e := os.Lstat(f)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 65536 {
			return nil, os.ErrPermission
		}
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	box, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return nil, e
	}
	m := &Manager{ctx: ctx, sock: sock, path: path, box: box}
	if fresh {
		state, e := emptyState()
		if e != nil {
			return nil, e
		}
		if e = m.save(state); e != nil {
			return nil, e
		}
	} else {
		b, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		plain, e := box.Open(nil, nil, b, []byte("zslm-nas-link/v1"))
		if e != nil || json.Unmarshal(plain, &m.cfg) != nil {
			return nil, errors.New("连接凭据校验失败")
		}
	}
	if _, e := tls.X509KeyPair(m.cfg.Cert, m.cfg.Key); e != nil {
		return nil, errors.New("设备密钥不可用")
	}
	m.start()
	return m, nil
}
func (m *Manager) save(v saved) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if e = secure.Replace(m.path, m.box.Seal(nil, nil, b, []byte("zslm-nas-link/v1"))); e != nil {
		return e
	}
	m.cfg = v
	return nil
}
func tokenNumber(v string) string {
	if !protocol.ValidToken(v) {
		return ""
	}
	id, _, _ := strings.Cut(v, ".")
	return id
}
func (m *Manager) snapshot() Status { m.mu.Lock(); defer m.mu.Unlock(); return m.status }
func (m *Manager) report(state, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.State = state
	m.status.Detail = msg
	m.status.Since = time.Now().Unix()
}

type observed struct {
	Socket
	manager *Manager
}

func (o observed) Begin(ctx context.Context, w Welcome) (net.Conn, error) {
	m := o.manager
	m.mu.Lock()
	m.status.Address = w.Address
	m.status.Access = w.Access
	m.mu.Unlock()
	return o.Socket.Begin(ctx, w)
}
func (m *Manager) start() {
	v := m.cfg
	pair, e := tls.X509KeyPair(v.Cert, v.Key)
	if e != nil {
		return
	}
	m.mu.Lock()
	prior := m.status
	m.status = Status{ID: v.ID, Server: v.Server, Pin: v.Pin, Next: v.Next, Switch: v.Switch, Until: v.Until, State: "off", Enabled: v.Enabled, DeviceKey: protocol.KeyID(pair.Leaf), TokenID: tokenNumber(v.Token), Standby: tokenNumber(v.Staged)}
	if prior.ID == v.ID && prior.Server == v.Server {
		m.status.Address = prior.Address
		m.status.Access = prior.Access
	}
	m.mu.Unlock()
	if !v.Enabled || m.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.cancel = cancel
	m.exited = make(chan struct{})
	go func() {
		defer close(m.exited)
		backoff := time.Second
		for ctx.Err() == nil {
			m.report("connecting", "正在验证服务端和设备身份")
			profile, e := m.sock.Network(ctx)
			if e == nil {
				o := Options{Credentials: v.Credentials, Device: pair, Network: profile, Endpoint: observed{m.sock, m}, Ready: func(w Welcome) { backoff = time.Second; m.report("online", "TLS 1.3 · X25519MLKEM768 · HTTP/2") }}
				e = o.RunOnce(ctx)
			}
			if ctx.Err() != nil {
				return
			}
			switch e {
			case ErrPending:
				m.report("pending", e.Error())
				backoff = 7 * time.Second
			case ErrPolicy:
				m.report("confirm", e.Error())
				return
			case ErrTrust, ErrCredentials, os.ErrPermission:
				m.report("blocked", e.Error())
				return
			default:
				if e == nil {
					e = ErrConnection
				}
				m.report("retry", e.Error())
				backoff = min(time.Minute, backoff*2)
			}
			jitter, _ := rand.Int(rand.Reader, big.NewInt(int64(backoff/5)))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff - time.Duration(jitter.Int64())):
			}
		}
	}()
}
func (m *Manager) stop() {
	if m.cancel != nil {
		m.cancel()
		<-m.exited
		m.cancel = nil
	}
}

func (m *Manager) apply(in Command) error {
	m.control.Lock()
	defer m.control.Unlock()
	v := m.cfg
	switch in.Action {
	case "bind":
		if in.Token == "" && v.ID == in.ID {
			in.Token = v.Token
		}
		fresh, err := in.Credentials.Normalized()
		if err != nil {
			return err
		}
		if v.ID != "" && (v.ID != fresh.ID || v.Server != fresh.Server) {
			return errors.New("更换设备或服务端请先解除绑定")
		}
		v.Credentials = fresh
		v.Enabled = true
	case "stop":
		v.Enabled = false
	case "start", "reload":
		if in.Action == "reload" && !v.Enabled {
			return nil
		}
		if v.Token == "" {
			return ErrCredentials
		}
		v.Enabled = true
	case "stage":
		if v.ID == "" || in.Token != "" && (!protocol.ValidToken(in.Token) || tokenNumber(in.Token) == tokenNumber(v.Token)) {
			return ErrCredentials
		}
		v.Staged = in.Token
		if e := m.save(v); e != nil {
			return e
		}
		m.mu.Lock()
		m.status.Standby = tokenNumber(v.Staged)
		m.mu.Unlock()
		return nil // stocking a replacement must not disturb the active tunnel
	case "switch":
		if !protocol.ValidToken(v.Staged) {
			return ErrCredentials
		}
		v.Token, v.Staged = v.Staged, ""
		v.Enabled = true
	case "forget":
		var e error
		if v, e = emptyState(); e != nil {
			return e
		}
	default:
		return os.ErrPermission
	}
	m.stop()
	if e := m.save(v); e != nil {
		m.report("blocked", "保存失败，连接已停止")
		return errors.New("保存连接失败，请检查本机空间")
	}
	m.start()
	return nil
}

func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if local.UID(r) != m.sock.UID || r.Method != "POST" || r.URL.Path != "/control" {
		http.Error(w, "forbidden", 403)
		return
	}
	var in Command
	if secure.Decode(http.MaxBytesReader(w, r.Body, 8192), &in) != nil {
		http.Error(w, "bad request", 400)
		return
	}
	var err error
	if in.Action != "status" {
		err = m.apply(in)
	}
	out := m.snapshot()
	if err != nil {
		out.Error = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
func Run(ctx context.Context, dir, control string, web Socket) error {
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || web.UID < 0 {
		return os.ErrPermission
	}
	lock, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("连接服务已运行")
	}
	m, e := newManager(ctx, dir, web)
	if e != nil {
		return e
	}
	defer func() { m.control.Lock(); defer m.control.Unlock(); m.stop() }()
	srv, l, e := local.Listen(control, -1, 0666, m)
	if e != nil {
		return e
	}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	e = srv.Serve(l)
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
