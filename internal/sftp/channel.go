// Package sftp translates a bounded subset of SFTP v3 to file requests.
// OpenSSH owns the transport, key verification and privilege separation.
// Only the web service has access to the volume registry and user data.
package sftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	Socket     = "/run/zslm-nas-plugins/sftp.sock"
	Login      = "zslm-nas-sftp"
	KeyAccount = "zslm-nas-sftp-key"
	MaxData    = 128 << 10
	maxFrame   = 256 << 10
	EnvTicket  = "ZSLMNAS_SFTP_TICKET"
)

type Request struct {
	Op     string `json:"op"`
	Auth   string `json:"auth,omitempty"`
	Path   string `json:"path,omitempty"`
	Handle string `json:"handle,omitempty"`
	Offset uint64 `json:"offset,omitempty"`
	Count  uint32 `json:"count,omitempty"`
	Data   []byte `json:"data,omitempty"`
}
type Entry struct {
	Name     string `json:"name"`
	Dir      bool   `json:"dir,omitempty"`
	Size     uint64 `json:"size,omitempty"`
	Modified uint32 `json:"modified,omitempty"`
	Writable bool   `json:"writable,omitempty"`
}
type Reply struct {
	Code    uint32  `json:"code"`
	Ticket  string  `json:"ticket,omitempty"`
	Handle  string  `json:"handle,omitempty"`
	Entries []Entry `json:"entries,omitempty"`
	Data    []byte  `json:"data,omitempty"`
}

func receive(r io.Reader) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || n > maxFrame {
		return nil, errors.New("invalid packet size")
	}
	buf := make([]byte, n)
	_, e := io.ReadFull(r, buf)
	return buf, e
}
func send(w io.Writer, b []byte) error {
	if len(b) == 0 || len(b) > maxFrame {
		return errors.New("oversize packet")
	}
	if n, err := w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))); err != nil {
		return err
	} else if n != 4 {
		return io.ErrShortWrite
	}
	n, e := w.Write(b)
	if n < len(b) && e == nil {
		return io.ErrShortWrite
	}
	return e
}
func ReadMessage(r io.Reader, v any) error {
	b, e := receive(r)
	if e != nil {
		return e
	}
	return secure.Decode(bytes.NewReader(b), v)
}
func WriteMessage(w io.Writer, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return send(w, b)
}
func connect(ctx context.Context, webID int) (net.Conn, error) {
	c, e := local.Dial(ctx, Socket)
	if e != nil {
		return nil, e
	}
	if webID <= 0 || local.PeerUID(c) != webID {
		c.Close()
		return nil, os.ErrPermission
	}
	return c, nil
}
func request(c net.Conn, q Request) (Reply, error) {
	var reply Reply
	if e := c.SetDeadline(time.Now().Add(45 * time.Second)); e != nil {
		return reply, e
	}
	if e := WriteMessage(c, q); e != nil {
		return reply, e
	}
	e := ReadMessage(c, &reply)
	return reply, e
}

// Key runs as a separate, non-login account, selected by sshd. A ticket is
// short-lived, single-use and only returned to the authenticating daemon.
// No client-controlled authorized_keys options or comments are echoed.
func Key(ctx context.Context, webID int, algorithm, encoded string, w io.Writer) error {
	if algorithm != "ssh-ed25519" || len(encoded) != 68 {
		return os.ErrPermission
	}
	key := algorithm + " " + encoded
	hash, e := secure.KeyDigest(key)
	if e != nil {
		return os.ErrPermission
	}
	c, e := connect(ctx, webID)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if e = WriteMessage(c, Request{Op: "key", Auth: hash}); e != nil {
		return e
	}
	var reply Reply
	if e = ReadMessage(c, &reply); e != nil {
		return e
	}
	if reply.Code != OK || !secure.Hex(reply.Ticket, 32) {
		return nil
	}
	_, e = fmt.Fprintf(w, "restrict,environment=\"%s=%s\" %s\n", EnvTicket, reply.Ticket, key)
	return e
}

// Session is the only command available through the dedicated account's
// login shell. It receives no file paths on its command line.
func Session(ctx context.Context, webID int) error {
	ticket := os.Getenv(EnvTicket)
	os.Unsetenv(EnvTicket)
	if !secure.Hex(ticket, 32) || os.Getenv("SSH_ORIGINAL_COMMAND") != "/usr/bin/zslm-nas sftp-session" {
		return os.ErrPermission
	}
	c, e := connect(ctx, webID)
	if e != nil {
		return e
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	reply, e := request(c, Request{Op: "start", Auth: ticket})
	if e != nil || reply.Code != OK {
		return os.ErrPermission
	}
	return bridge(ctx, c, os.Stdin, os.Stdout)
}

// Keep watching the broker even when the remote client is idle. Revocation
// closes the broker socket and must end the dedicated login process without
// waiting for another operation or the SSH timeout. Descriptors 0 and 1 are
// owned by that process only. It exits as soon as this function returns.
func bridge(ctx context.Context, c net.Conn, input io.ReadCloser, output io.Writer) error {
	if err := c.SetDeadline(time.Time{}); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer c.Close()
	defer input.Close()
	replies := make(chan Reply)
	done := make(chan error, 2)
	go func() {
		for {
			var reply Reply
			if e := ReadMessage(c, &reply); e != nil {
				done <- e
				return
			}
			select {
			case replies <- reply:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		done <- run(input, output, func(q Request) (Reply, error) {
			if e := c.SetDeadline(time.Now().Add(45 * time.Second)); e != nil {
				return Reply{}, e
			}
			if e := WriteMessage(c, q); e != nil {
				return Reply{}, e
			}
			select {
			case reply := <-replies:
				return reply, c.SetDeadline(time.Time{})
			case <-ctx.Done():
				return Reply{}, ctx.Err()
			}
		})
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case e := <-done:
		return e
	}
}
