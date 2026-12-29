package media

import (
	"bufio"
	"bytes"
	"context"
	"math/rand/v2"
	"net"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
)

const (
	group         = "239.255.255.250:1900"
	serverName    = "Linux/6 UPnP/1.0 ZslmNAS/1.0"
	deviceURN     = "urn:schemas-upnp-org:device:MediaServer:1"
	directoryURN  = "urn:schemas-upnp-org:service:ContentDirectory:1"
	connectionURN = "urn:schemas-upnp-org:service:ConnectionManager:1"
)

func location(g model.MediaGrant) string { return "http://" + net.JoinHostPort(g.Host, Port) }
func targets(g model.MediaGrant) []string {
	return []string{"upnp:rootdevice", uuid(g), deviceURN, directoryURN, connectionURN}
}
func usn(g model.MediaGrant, kind string) string {
	u := uuid(g)
	if u == kind {
		return u
	}
	return u + "::" + kind
}
func announce(g model.MediaGrant, kind, mode string) []byte {
	head := "NOTIFY * HTTP/1.1\r\nHOST: " + group + "\r\nNT: " + kind + "\r\nNTS: ssdp:" + mode + "\r\n"
	if mode == "reply" {
		head = "HTTP/1.1 200 OK\r\nEXT:\r\nST: " + kind + "\r\nDATE: " + time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT") + "\r\n"
	}
	if mode != "byebye" {
		head += "CACHE-CONTROL: max-age=900\r\nLOCATION: " + location(g) + "/device.xml\r\nSERVER: " + serverName + "\r\n"
	}
	return []byte(head + "USN: " + usn(g, kind) + "\r\n\r\n")
}
func search(g model.MediaGrant, b []byte) ([]string, time.Duration) {
	if len(b) > 2048 || !bytes.HasSuffix(b, []byte("\r\n\r\n")) {
		return nil, 0
	}
	tr := textproto.NewReader(bufio.NewReader(bytes.NewReader(b)))
	line, e := tr.ReadLine()
	if e != nil || line != "M-SEARCH * HTTP/1.1" {
		return nil, 0
	}
	hdr, e := tr.ReadMIMEHeader()
	if e != nil || hdr.Get("Host") != group || !strings.EqualFold(hdr.Get("Man"), "\"ssdp:discover\"") {
		return nil, 0
	}
	mx, e := strconv.Atoi(hdr.Get("Mx"))
	if e != nil || mx < 1 {
		return nil, 0
	}
	delay := time.Duration(rand.IntN(1000*min(mx, 3))) * time.Millisecond
	kind := hdr.Get("St")
	list := targets(g)
	if kind == "ssdp:all" {
		return list, delay
	}
	if slices.Contains(list, kind) {
		return []string{kind}, delay
	}
	return nil, 0
}

type discovery struct {
	recv, send *net.UDPConn
	addr       *net.UDPAddr
	cancel     context.CancelFunc
	done       chan struct{}
	g          model.MediaGrant
}

func startDiscovery(g model.MediaGrant, index int) (*discovery, error) {
	nic, e := net.InterfaceByIndex(index)
	if e != nil {
		return nil, e
	}
	addr, _ := net.ResolveUDPAddr("udp4", group)
	recv, e := net.ListenMulticastUDP("udp4", nic, addr)
	if e != nil {
		return nil, e
	}
	send, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(g.Host)})
	if e != nil {
		recv.Close()
		return nil, e
	}
	raw, e := send.SyscallConn()
	if e == nil {
		var setErr error
		e = raw.Control(func(fd uintptr) {
			ip := [4]byte(net.ParseIP(g.Host).To4())
			setErr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ip)
			if setErr == nil {
				setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
			}
		})
		if e == nil {
			e = setErr
		}
	}
	if e != nil {
		recv.Close()
		send.Close()
		return nil, e
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &discovery{recv: recv, send: send, addr: addr, g: g, cancel: cancel, done: make(chan struct{})}
	go d.serve(ctx)
	return d, nil
}
func (d *discovery) broadcast(mode string) {
	for _, t := range targets(d.g) {
		_, _ = d.send.WriteToUDP(announce(d.g, t, mode), d.addr)
	}
}
func (d *discovery) serve(ctx context.Context) {
	defer close(d.done)
	d.broadcast("alive")
	next := time.Now().Add(5 * time.Minute)
	var buf [2049]byte
	slots := make(chan struct{}, 16)
	budget, reset := 16, time.Now().Add(time.Second)
	for {
		if time.Now().After(next) {
			d.broadcast("alive")
			next = time.Now().Add(5 * time.Minute)
		}
		d.recv.SetReadDeadline(next)
		n, remote, e := d.recv.ReadFromUDP(buf[:])
		if e != nil {
			if err, ok := e.(net.Error); ok && err.Timeout() {
				continue
			}
			return
		}
		if remote.Port < 1024 || !slices.Contains(d.g.Clients, remote.IP.String()) {
			continue
		}
		if time.Now().After(reset) {
			budget = 16
			reset = time.Now().Add(time.Second)
		}
		if budget <= 0 {
			continue
		}
		kinds, delay := search(d.g, buf[:n])
		if len(kinds) == 0 {
			continue
		}
		budget--
		select {
		case slots <- struct{}{}:
		default:
			continue
		}
		go func() {
			defer func() { <-slots }()
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			for _, t := range kinds {
				_, _ = d.send.WriteToUDP(announce(d.g, t, "reply"), remote)
			}
		}()
	}
}
func (d *discovery) close() {
	d.cancel()
	d.recv.Close()
	<-d.done
	d.broadcast("byebye")
	d.send.Close()
}
