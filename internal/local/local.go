// Package local handles Unix-domain connections authenticated by Linux peer
// credentials. No authorization decisions depend on HTTP headers.
package local

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

type key struct{}

func peer(ctx context.Context, c net.Conn) context.Context {
	unix, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	raw, e := unix.SyscallConn()
	if e != nil {
		return ctx
	}
	var id *syscall.Ucred
	e = raw.Control(func(fd uintptr) { id, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if e != nil || id == nil {
		return ctx
	}
	return context.WithValue(ctx, key{}, int(id.Uid))
}

// PeerUID identifies a Unix peer before exchanging any credential or TLS byte.
func PeerUID(c net.Conn) int {
	uid, ok := peer(context.Background(), c).Value(key{}).(int)
	if !ok {
		return -1
	}
	return uid
}

func UID(r *http.Request) int {
	u, ok := r.Context().Value(key{}).(int)
	if !ok {
		return -1
	}
	return u
}

func Listen(path string, gid int, perm os.FileMode, h http.Handler) (*http.Server, net.Listener, error) {
	if st, e := os.Lstat(path); e == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, nil, errors.New("拒绝替换非套接字")
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, nil, errors.New("套接字正在使用")
		}
		// A timeout, overloaded listener or permission error is not evidence
		// of a dead socket. Reclaim only a refused, unchanged endpoint.
		next, statErr := os.Lstat(path)
		if !errors.Is(err, syscall.ECONNREFUSED) || statErr != nil || !os.SameFile(st, next) {
			return nil, nil, errors.New("套接字状态不确定，拒绝替换")
		}
		if e = os.Remove(path); e != nil {
			return nil, nil, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, nil, e
	}
	l, e := net.Listen("unix", path)
	if e != nil {
		return nil, nil, e
	}
	if gid != -1 {
		if e = os.Chown(path, -1, gid); e != nil {
			l.Close()
			return nil, nil, e
		}
	}
	if e = os.Chmod(path, perm); e != nil {
		l.Close()
		return nil, nil, e
	}
	return &http.Server{Handler: h, ConnContext: peer, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 35 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}, l, nil
}
func Dial(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "unix", path)
}
func Client(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return Dial(ctx, path)
	}, MaxIdleConns: 4, IdleConnTimeout: 15 * time.Second}, Timeout: 35 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
