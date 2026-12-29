// Package link contains the unprivileged, outbound-only NAS connector.
// There is intentionally no option for choosing a local TCP destination.
package link

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

var (
	ErrCredentials = errors.New("凭据、设备密钥或授权无效，已停止自动重试")
	ErrPending     = errors.New("等待服务端管理员核对设备公钥指纹")
	ErrInUse       = errors.New("已有连接或其他设备正在申请绑定")
	ErrTrust       = errors.New("握手失败，请核对证书指纹、名称、系统时间、TLS 1.3 和混合密钥交换")
	ErrConnection  = errors.New("连接中断，等待重试")
	ErrPolicy      = errors.New("请在 NAS 确认访问地址和证书后开放入口")
)

type Credentials struct {
	Server string `json:"server"`
	ID     string `json:"id"`
	Token  string `json:"token"`
	Pin    string `json:"pin,omitempty"`
	Next   string `json:"next,omitempty"`
	Switch int64  `json:"switch,omitempty"`
	Until  int64  `json:"until,omitempty"`
}

func (c Credentials) Normalized() (Credentials, error) {
	var e error
	if c.Server, e = protocol.Authority(c.Server); e != nil {
		return c, e
	}
	if !protocol.ValidID(c.ID) || !protocol.ValidToken(c.Token) {
		return c, ErrCredentials
	}
	if c.Pin, e = protocol.CanonicalPin(c.Pin); e != nil {
		return c, e
	}
	if c.Next, e = protocol.CanonicalPin(c.Next); e != nil {
		return c, e
	}
	if c.Next != "" && (c.Pin == "" || c.Next == c.Pin || c.Switch <= 0 || c.Until < c.Switch) || c.Next == "" && (c.Switch != 0 || c.Until != 0) {
		return c, errors.New("请核对新旧证书指纹及换证时间")
	}
	return c, nil
}
func (c Credentials) trusted(pin string, now int64) bool {
	if c.Next == "" {
		return secure.Same(c.Pin, pin)
	}
	return now < c.Until && secure.Same(c.Pin, pin) || now >= c.Switch && secure.Same(c.Next, pin)
}

type Welcome struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Access  string `json:"access"`
	Session string `json:"session"`
}
type Endpoint interface {
	Begin(context.Context, Welcome) (net.Conn, error)
	Open(context.Context, Welcome, string) (net.Conn, error)
}
type Options struct {
	Credentials Credentials
	Network     netcfg.Profile
	Device      tls.Certificate
	Endpoint    Endpoint
	Ready       func(Welcome)
}

func (o Options) connect(ctx context.Context) (*http.ClientConn, error) {
	h, _, _ := net.SplitHostPort(o.Credentials.Server)
	cfg := &tls.Config{
		ServerName: h, Certificates: []tls.Certificate{o.Device}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{"h2", protocol.Marker},
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if !protocol.Strict(cs) {
			return ErrTrust
		}
		if o.Credentials.Pin != "" {
			leaf := cs.PeerCertificates[0]
			if !o.Credentials.trusted(protocol.Fingerprint(leaf.Raw), time.Now().Unix()) || protocol.VerifyLeaf(leaf, h, false) != nil {
				return ErrTrust
			}
		}
		return nil
	}
	// A user-pinned self-signed leaf is the *only* trust anchor in this
	// branch. The callback enforces pin, DNS/IP SAN, time and purpose before
	// the client sends its certificate or any application data.
	if o.Credentials.Pin != "" {
		cfg.InsecureSkipVerify = true
	}
	var dialErr error
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr != o.Credentials.Server {
			return nil, ErrTrust
		}
		base, err := o.Network.CloudDial(ctx, addr)
		if err != nil {
			dialErr = ErrConnection
			for _, x := range []error{netcfg.ErrDNS, netcfg.ErrPolicy, netcfg.ErrConnect} {
				if errors.Is(err, x) {
					dialErr = x
				}
			}
			return nil, dialErr
		}
		conn := tls.Client(base, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			base.Close()
			// A closing proxy or interrupted TCP handshake has not delivered
			// a certificate verdict. Retry the same strict TLS policy only.
			var transport *net.OpError
			dialErr = ErrTrust
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &transport) {
				dialErr = ErrConnection
			}
			return nil, dialErr
		}
		return conn, nil
	}
	protos := new(http.Protocols)
	protos.SetHTTP2(true)
	tr := &http.Transport{Protocols: protos, DialTLSContext: dial, DisableCompression: true, MaxResponseHeaderBytes: 16384,
		HTTP2: &http.HTTP2Config{WriteByteTimeout: 30 * time.Second, StrictMaxConcurrentRequests: true}}
	cc, e := tr.NewClientConn(ctx, "https", o.Credentials.Server)
	if e != nil {
		if dialErr != nil {
			return nil, dialErr
		}
		return nil, ErrConnection
	}
	return cc, nil
}

// open starts a full duplex HTTP/2 stream initiated on the NAS side. A
// response will not arrive on an idle data stream until a visitor is waiting.
func (o Options) open(ctx context.Context, cc *http.ClientConn, path string) (*io.PipeWriter, *http.Response, error) {
	reader, writer := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+o.Credentials.Server+path, reader)
	if err != nil {
		reader.Close()
		writer.Close()
		return nil, nil, ErrConnection
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if path == protocol.Control {
		req.Header.Set("X-Client", o.Credentials.ID)
		req.Header.Set("Authorization", "Bearer "+o.Credentials.Token)
	}
	req.ContentLength = -1
	resp, e := cc.RoundTrip(req)
	if e != nil {
		reader.Close()
		writer.Close()
		return nil, nil, ErrConnection
	}
	if resp.StatusCode != 200 {
		writer.Close()
		resp.Body.Close()
		switch resp.StatusCode {
		case 202:
			return nil, nil, ErrPending
		case 403, 401:
			return nil, nil, ErrCredentials
		case 409:
			return nil, nil, ErrInUse
		default:
			return nil, nil, ErrConnection
		}
	}
	return writer, resp, nil
}

// RunOnce never redials or replays requests. Its caller must wait for all
// previously authenticated streams to end before starting another attempt.
func (o Options) RunOnce(parent context.Context) error {
	var err error
	if o.Credentials, err = o.Credentials.Normalized(); err != nil {
		return err
	}
	if o.Network, err = o.Network.Normalized(); err != nil {
		return err
	}
	if o.Endpoint == nil || o.Device.Leaf == nil {
		return ErrCredentials
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	handshake, stop := context.WithTimeout(ctx, 22*time.Second)
	cc, e := o.connect(handshake)
	stop()
	if e != nil {
		return e
	}
	closeConn := context.AfterFunc(ctx, func() { cc.Close() })
	defer closeConn()
	defer cc.Close()
	timer := time.AfterFunc(20*time.Second, cancel)
	defer timer.Stop()
	writer, resp, e := o.open(ctx, cc, protocol.Control)
	if e != nil {
		return e
	}
	defer writer.Close()
	defer resp.Body.Close()
	// Close before an established connection can outlive either peer's
	// certificate, or a retiring manual pin. The next attempt revalidates TLS.
	if resp.TLS == nil || !protocol.Strict(*resp.TLS) {
		return ErrTrust
	}
	leaf := resp.TLS.PeerCertificates[0]
	expires := leaf.NotAfter
	if o.Device.Leaf.NotAfter.Before(expires) {
		expires = o.Device.Leaf.NotAfter
	}
	if o.Credentials.Next != "" && secure.Same(protocol.Fingerprint(leaf.Raw), o.Credentials.Pin) {
		cutoff := time.Unix(o.Credentials.Until, 0)
		if cutoff.Before(expires) {
			expires = cutoff
		}
	}
	if !time.Now().Before(expires) {
		return ErrTrust
	}
	expiry := time.AfterFunc(time.Until(expires), cancel)
	defer expiry.Stop()
	address, access := resp.Header.Get("X-Device-Address"), resp.Header.Get("X-Device-Access")
	canonical, e := protocol.Authority(address)
	h, _, _ := net.SplitHostPort(canonical)
	_, ipErr := netip.ParseAddr(h)
	if e != nil || canonical != address || !protocol.ValidAccess(access) || ipErr != nil && !strings.HasPrefix(h, access+".") {
		return ErrTrust
	}
	greeting := Welcome{o.Credentials.ID, address, access, secure.Random(20)}
	lease, e := o.Endpoint.Begin(ctx, greeting)
	if e != nil {
		return e
	}
	if o.Ready != nil {
		o.Ready(greeting)
	}
	timer.Reset(protocol.Timeout)
	var group sync.WaitGroup
	defer func() {
		cancel()
		if lease != nil {
			lease.Close()
		}
		writer.Close()
		resp.Body.Close()
		cc.Close()
		group.Wait()
	}()
	if lease != nil {
		group.Go(func() { var b [1]byte; lease.Read(b[:]); cancel() })
	}
	group.Go(func() {
		defer cancel()
		var heartbeat [1]byte
		for {
			if _, e := io.ReadFull(resp.Body, heartbeat[:]); e != nil || heartbeat[0] != 1 {
				return
			}
			timer.Reset(protocol.Timeout)
		}
	})
	capacity := make(chan struct{}, protocol.MaxStreams)
	for range 2 {
		group.Go(func() {
			defer cancel()
			for {
				select {
				case capacity <- struct{}{}:
				case <-ctx.Done():
					return
				}
				w, r, e := o.open(ctx, cc, protocol.Channel)
				if e != nil {
					return
				}
				origin := r.Header.Get("X-Client-IP")
				ip, err := netip.ParseAddr(origin)
				if err != nil || ip.Zone() != "" {
					r.Body.Close()
					w.Close()
					return
				}
				group.Go(func() {
					defer func() { <-capacity }()
					defer r.Body.Close()
					defer w.Close()
					c, e := o.Endpoint.Open(ctx, greeting, origin)
					if e != nil {
						return
					}
					defer c.Close()
					bridge(ctx, c, w, r.Body)
				})
			}
		})
	}
	tick := time.NewTicker(protocol.Heartbeat)
	defer tick.Stop()
	check := time.NewTicker(time.Second)
	defer check.Stop()
	// GOAWAY can leave the control stream and both pre-opened channels
	// alive indefinitely. No further RoundTrip is guaranteed while idle.
	// Exclude a full transport (including pending stream resets) and
	// sample twice, as Available and InFlight are separate snapshots.
	draining := false
	if _, e := writer.Write([]byte{1}); e != nil {
		return ErrConnection
	}
	for {
		select {
		case <-ctx.Done():
			return ErrConnection
		case <-tick.C:
			if _, e := writer.Write([]byte{1}); e != nil {
				return ErrConnection
			}
		case <-check.C:
			blocked := cc.Available() == 0 && cc.InFlight() < protocol.TunnelCapacity
			if blocked && draining {
				return ErrConnection
			}
			draining = blocked
		}
	}
}

func bridge(ctx context.Context, c net.Conn, writer *io.PipeWriter, reader io.ReadCloser) {
	stop := context.AfterFunc(ctx, func() { c.Close(); writer.Close(); reader.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(writer, c)
		// Sending END_STREAM is enough. Closing the response here would
		// issue RST_STREAM while the final request bytes are still queued.
		writer.Close()
	}()
	io.Copy(c, reader)
	c.Close()
	writer.Close()
	<-done
}
