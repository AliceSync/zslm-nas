package web

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sftp"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

type SFTPSocket struct {
	Path            string
	UserUID, KeyUID int
}
type shareTicket struct {
	who   string
	rev   uint64
	grant model.SFTPDevice
	until time.Time
}
type fileGateway struct {
	mu       sync.Mutex
	tickets  map[string]shareTicket
	sessions map[net.Conn]*fileSession
	writers  chan struct{}
	ready    bool
}

func (s *Server) startSFTP(ctx context.Context, cfg SFTPSocket) error {
	if cfg.UserUID <= 0 || cfg.KeyUID <= 0 || cfg.UserUID == cfg.KeyUID || cfg.UserUID == os.Geteuid() || cfg.KeyUID == os.Geteuid() || cfg.Path == "" {
		return os.ErrPermission
	}
	_, listener, e := local.Listen(cfg.Path, -1, 0666, http.NotFoundHandler())
	if e != nil {
		return e
	}
	s.sftp.ready = true
	s.loops.Go(func() {
		stop := context.AfterFunc(ctx, func() { listener.Close() })
		defer stop()
		slots := make(chan struct{}, 32)
		var clients sync.WaitGroup
		defer clients.Wait()
		for {
			conn, e := listener.Accept()
			if e != nil {
				if ctx.Err() == nil {
					s.sftp.mu.Lock()
					s.sftp.ready = false
					s.sftp.mu.Unlock()
					s.warn("SFTP 接口已离线", "请检查共享服务和本机通信套接字。", "shares", e)
				}
				return
			}
			uid := local.PeerUID(conn)
			if uid != cfg.KeyUID && uid != cfg.UserUID {
				conn.Close()
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			clients.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				done := context.AfterFunc(ctx, func() { conn.Close() })
				defer done()
				s.sftpSession(ctx, conn, uid == cfg.KeyUID)
			})
		}
	})
	return nil
}

func (s *Server) keyTicket(key string, now time.Time) sftp.Reply {
	reject := sftp.Reply{Code: sftp.Denied}
	if !secure.Hex(key, 32) {
		return reject
	}
	data := s.store.Snapshot()
	who, grant, ok := data.SFTPByKey(key, now)
	if !ok {
		return reject
	}
	gateway := &s.sftp
	gateway.mu.Lock()
	defer gateway.mu.Unlock()
	for k, t := range gateway.tickets {
		if !now.Before(t.until) {
			delete(gateway.tickets, k)
		}
	}
	if len(gateway.tickets) >= 512 {
		return reject
	}
	ticket := secure.Random(32)
	gateway.tickets[secure.Digest(ticket)] = shareTicket{who, data.Users[who].Revision, grant, now.Add(time.Minute)}
	return sftp.Reply{Ticket: ticket}
}
func (s *Server) claimTicket(conn net.Conn, value string, now time.Time) *fileSession {
	if !secure.Hex(value, 32) {
		return nil
	}
	g := &s.sftp
	g.mu.Lock()
	defer g.mu.Unlock()
	digest := secure.Digest(value)
	t, ok := g.tickets[digest]
	delete(g.tickets, digest)
	if !ok || !now.Before(t.until) || len(g.sessions) >= 20 {
		return nil
	}
	f := &fileSession{app: s, who: t.who, rev: t.rev, grant: t.grant, handles: map[string]*fileHandle{}}
	if !f.active() {
		return nil
	}
	g.sessions[conn] = f
	return f
}
func (s *Server) pruneShares() {
	g := &s.sftp
	g.mu.Lock()
	defer g.mu.Unlock()
	for c, f := range g.sessions {
		if !f.active() {
			_ = c.Close()
		}
	}
	for k, t := range g.tickets {
		f := fileSession{app: s, who: t.who, grant: t.grant, rev: t.rev}
		if !f.active() {
			delete(g.tickets, k)
		}
	}
}
func fileError(e error) sftp.Reply {
	switch {
	case errors.Is(e, io.EOF):
		return sftp.Reply{Code: sftp.EOF}
	case errors.Is(e, os.ErrNotExist):
		return sftp.Reply{Code: sftp.Missing}
	case errors.Is(e, os.ErrPermission), errors.Is(e, vault.ErrUnsafe), errors.Is(e, vault.ErrPath):
		return sftp.Reply{Code: sftp.Denied}
	default:
		return sftp.Reply{Code: sftp.Failed}
	}
}

func (s *Server) sftpSession(ctx context.Context, c net.Conn, issuer bool) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var hello sftp.Request
	if e := sftp.ReadMessage(c, &hello); e != nil {
		return
	}
	if issuer {
		if hello.Op == "key" {
			_ = sftp.WriteMessage(c, s.keyTicket(hello.Auth, time.Now()))
		}
		return
	}
	if hello.Op != "start" {
		return
	}
	f := s.claimTicket(c, hello.Auth, time.Now())
	if f == nil {
		_ = sftp.WriteMessage(c, sftp.Reply{Code: sftp.Denied})
		return
	}
	defer func() {
		s.sftp.mu.Lock()
		delete(s.sftp.sessions, c)
		s.sftp.mu.Unlock()
		f.abort()
	}()
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	if sftp.WriteMessage(c, sftp.Reply{}) != nil {
		return
	}
	s.audit.record(f.who, "sftp", "SFTP 登录", f.grant.Label, true)
	until := time.Now().Add(12 * time.Hour)
	if f.grant.Expires.Before(until) {
		until = f.grant.Expires
	}
	for run.Err() == nil && f.active() {
		deadline := time.Now().Add(3 * time.Minute)
		if deadline.After(until) {
			deadline = until
		}
		c.SetDeadline(deadline)
		var req sftp.Request
		if sftp.ReadMessage(c, &req) != nil {
			return
		}
		if time.Now().After(until) || !f.active() {
			return
		}
		resp, e := f.call(run, req)
		if e != nil {
			resp = fileError(e)
		}
		if !f.active() || sftp.WriteMessage(c, resp) != nil {
			return
		}
	}
}
