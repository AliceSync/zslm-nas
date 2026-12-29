// Package server implements the standalone self-hosted 作死Nas relay.
package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Token struct {
	ID     string `json:"id"`
	Issued int64  `json:"issued"`
	Until  int64  `json:"until,omitempty"`
	Verify string `json:"verify,omitempty"`
}
type Device struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Access   string  `json:"access"`
	Address  string  `json:"address,omitempty"`
	Bound    string  `json:"bound,omitempty"`
	Current  string  `json:"current"`
	Disabled bool    `json:"disabled"`
	Epoch    uint64  `json:"epoch"`
	Rate     int     `json:"rate"` // aggregate KiB per second, zero is unmetered
	Streams  int     `json:"streams"`
	Tokens   []Token `json:"tokens"`
}
type Event struct {
	Time   int64  `json:"time"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	Actor  string `json:"actor,omitempty"`
	Device string `json:"device,omitempty"`
	Token  string `json:"token,omitempty"`
}
type account struct {
	Name     string
	Hash     secure.Password
	OTP      string
	LastStep int64
	Allow    []string
}
type database struct {
	Admin   account
	Devices map[string]Device
	Log     []Event
	Retired []string
}
type approval struct {
	Key string
	At  time.Time
}
type Store struct {
	mu         sync.Mutex
	lock       *os.File
	path       string
	key        []byte
	db         database
	candidates map[string]approval
	online     map[string]*link
	byName     map[string]*link
	broken     bool
	zone       string
	port       string
	reserved   []string
	ipRoutes   map[string]bool // eligible local destinations of the public TCP listener
}

func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haltLocked()
	if s.lock != nil {
		s.lock.Close()
		s.lock = nil
	}
}
func (s *Store) haltLocked() {
	s.broken = true
	for _, l := range s.online {
		s.dropLocked(l)
	}
}
func lockDir(dir string) (*os.File, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("状态目录必须属于本用户且权限为 0700")
	}
	f, e := os.OpenFile(filepath.Join(dir, "server.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("授权库正在使用")
	}
	return f, nil
}
func privateFile(path string) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("授权文件权限不安全")
	}
	return nil
}

// Open fails closed on an incomplete store. Never regenerate a missing MAC
// key or silently re-enable first registration after losing the database.
func Open(dir, zone, port string) (*Store, error) {
	if !netcfg.Name(zone) || len(zone) > 225 || !netcfg.Port(port) {
		return nil, errors.New("访问域名或端口无效")
	}
	f, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	path := filepath.Join(dir, "server.json")
	secret := filepath.Join(dir, "token.mac")
	s := &Store{lock: f, path: path, zone: zone, port: port, candidates: make(map[string]approval), online: make(map[string]*link), byName: make(map[string]*link)}
	marker := filepath.Join(dir, "server.initialized")
	e1, e2, e3 := privateFile(path), privateFile(secret), privateFile(marker)
	if os.IsNotExist(e1) && os.IsNotExist(e2) && os.IsNotExist(e3) {
		// A CLI install provisions the store before publishing config.json.
		// An existing installation must never become a fresh registration.
		if _, err := os.Lstat(filepath.Join(dir, "config.json")); !os.IsNotExist(err) {
			return nil, errors.New("已配置的服务端缺少授权库，拒绝重新初始化")
		}
		s.key = make([]byte, 32)
		rand.Read(s.key)
		if err = secure.CreateOnce(secret, s.key); err != nil {
			return nil, err
		}
		s.db.Devices = map[string]Device{}
		if err = secure.Save(path, &s.db); err != nil {
			return nil, err
		}
		if err = secure.CreateOnce(marker, []byte(secure.Digest(string(s.key)))); err != nil {
			return nil, err
		}
	} else {
		if e1 != nil || e2 != nil || e3 != nil {
			return nil, errors.New("授权库或校验密钥缺失、权限错误")
		}
		if s.key, err = os.ReadFile(secret); err != nil || len(s.key) != 32 {
			return nil, errors.New("无效的授权校验密钥")
		}
		if sum, readErr := os.ReadFile(marker); readErr != nil || !secure.Same(string(sum), secure.Digest(string(s.key))) {
			return nil, errors.New("授权库与校验密钥不匹配")
		}
		if err = secure.Load(path, &s.db); err != nil || !s.db.valid() {
			return nil, errors.New("中继授权库校验失败")
		}
	}
	// A durable intent marker precedes each cutover. On a crash, revoke
	// rather than risk resurrecting the previous credential.
	intent := s.path + ".changing"
	if data, err := os.ReadFile(intent); err == nil {
		id := string(data)
		if !protocol.ValidID(id) {
			return nil, errors.New("授权恢复记录损坏")
		}
		if device, exists := s.db.Devices[id]; exists {
			device = suspended(device)
			s.db.Devices[id] = device
			if e := s.saveLocked(Event{Action: "recovered", IP: "local", Device: id}); e != nil {
				return nil, e
			}
		}
		if e := os.Remove(intent); e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ok = true
	return s, nil
}
func goodName(s string) bool {
	return utf8.ValidString(s) && len(s) > 0 && len(s) <= 96 && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}
func goodIP(v string) bool {
	a, e := netip.ParseAddr(v)
	return e == nil && netcfg.ValidIP(a) && a.Unmap().String() == v
}
func validPrefixes(list []string) bool {
	if len(list) > 32 {
		return false
	}
	for _, x := range list {
		p, err := netip.ParsePrefix(x)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return false
		}
	}
	return true
}
func (db database) valid() bool {
	if db.Devices == nil || len(db.Devices) > 1024 || len(db.Log) > 512 {
		return false
	}
	a := db.Admin
	if a.Name != "" {
		if !goodName(a.Name) || !a.Hash.Valid() || !secure.ValidSecret(a.OTP) || a.LastStep <= 0 || !validPrefixes(a.Allow) {
			return false
		}
	} else if a.Hash != (secure.Password{}) || a.OTP != "" || a.LastStep != 0 || len(a.Allow) != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, item := range db.Retired {
		if seen[item] || !protocol.ValidAccess(item) && !goodIP(item) {
			return false
		}
		seen[item] = true
	}
	for id, d := range db.Devices {
		if d.Epoch == 0 || id != d.ID || !protocol.ValidID(id) || !protocol.ValidAccess(d.Access) || !goodName(d.Name) || d.Streams < 1 || d.Streams > protocol.MaxStreams || d.Rate < 0 || d.Rate > 1048576 || len(d.Tokens) > 4 || seen[d.Access] || d.Address != "" && (!goodIP(d.Address) || seen[d.Address]) {
			return false
		}
		seen[d.Access] = true
		if d.Address != "" {
			seen[d.Address] = true
		}
		if d.Bound != "" && !secure.Hex(strings.ToLower(d.Bound), 32) {
			return false
		}
		active := d.Current == ""
		ids := map[string]bool{}
		for _, t := range d.Tokens {
			if !secure.Hex(t.ID, 8) || !secure.Hex(t.Verify, 32) || ids[t.ID] || t.Issued <= 0 || t.Until != 0 && t.Until <= t.Issued {
				return false
			}
			ids[t.ID] = true
			if t.ID == d.Current {
				active = true
			}
		}
		if !active {
			return false
		}
	}
	return true
}
func (s *Store) address(d Device) string {
	host := d.Access + "." + s.zone
	if d.Address != "" {
		host = d.Address
	}
	return net.JoinHostPort(host, s.port)
}
func (s *Store) mac(id, token string) string {
	h := hmac.New(sha256.New, s.key)
	h.Write([]byte(id + "\x00" + token))
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Store) saveLocked(ev Event) error {
	if s.broken {
		return os.ErrClosed
	}
	ev.Time = time.Now().Unix()
	s.db.Log = append(s.db.Log, ev)
	if len(s.db.Log) > 512 {
		s.db.Log = slices.Clone(s.db.Log[len(s.db.Log)-512:])
	}
	if err := secure.Save(s.path, &s.db); err != nil {
		s.haltLocked()
		return errors.New("授权库无法写入，转发已停用")
	}
	return nil
}

type Change struct {
	Action  string `json:"action"`
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
	Token   string `json:"token,omitempty"` // public token number, never its secret
	Key     string `json:"key,omitempty"`
	Days    int    `json:"days,omitempty"`
	Rate    int    `json:"rate,omitempty"`
	Streams int    `json:"streams,omitempty"`
}

type Issued struct {
	ID    string `json:"id"`
	Token string `json:"token,omitempty"`
	URL   string `json:"url"`
}

var errChange = errors.New("请核对设备、凭据状态和操作参数")

func live(t Token, now int64) bool { return t.Until == 0 || t.Until > now }
func (d Device) find(id string) int {
	return slices.IndexFunc(d.Tokens, func(t Token) bool { return t.ID == id })
}

func (s *Store) change(ip string, c Change) (Issued, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result Issued
	if s.broken {
		return result, os.ErrClosed
	}
	d, exists := s.db.Devices[c.ID]
	if c.Action == "create" {
		if c.ID != "" || len(s.db.Devices) >= 1024 || !goodName(c.Name) {
			return result, errChange
		}
		if c.Address != "" {
			if s.ipRoutes != nil && !s.ipRoutes[c.Address] {
				return result, errors.New("独立 IP 必须属于当前服务器的公开监听地址，修改网卡后请重启中继")
			}
			if !goodIP(c.Address) || slices.Contains(s.reserved, c.Address) || slices.Contains(s.db.Retired, c.Address) {
				return result, errChange
			}
			for _, other := range s.db.Devices {
				if c.Address == other.Address {
					return result, errChange
				}
			}
		}
		d = Device{ID: "cn_" + secure.Random(16), Name: c.Name, Access: protocol.AccessID(), Epoch: 1, Streams: protocol.MaxStreams, Address: c.Address}
		if slices.Contains(s.db.Retired, d.Access) {
			return result, errChange
		}
		for _, other := range s.db.Devices {
			if d.Access == other.Access {
				return result, errChange
			}
		}
	} else if !exists {
		return result, errChange
	}
	d.Tokens = slices.Clone(d.Tokens)
	now := time.Now()
	old := d.Current
	d.Tokens = slices.DeleteFunc(d.Tokens, func(t Token) bool { return !live(t, now.Unix()) })
	if d.find(d.Current) < 0 {
		d.Current = ""
	}
	drop := old != d.Current
	switch c.Action {
	case "create", "issue":
		if c.Days < 0 || c.Days > 3650 {
			return result, errChange
		}
		if len(d.Tokens) >= 4 {
			return result, errors.New("设备最多保留四枚 Token，请先吊销一枚")
		}
		t := Token{ID: secure.Random(8), Issued: now.Unix()}
		if c.Days > 0 {
			t.Until = now.AddDate(0, 0, c.Days).Unix()
		}
		result.Token = t.ID + "." + secure.Random(32)
		c.Token = t.ID
		t.Verify = s.mac(d.ID, result.Token)
		d.Tokens = append(d.Tokens, t)
		if c.Action == "create" {
			d.Current = t.ID
		}
	case "rotate", "revoke":
		index := d.find(c.Token)
		if index < 0 {
			return result, errChange
		}
		if c.Action == "rotate" {
			if d.Current == c.Token {
				return result, errChange
			}
			if i := d.find(d.Current); i >= 0 {
				d.Tokens = slices.Delete(d.Tokens, i, i+1)
			}
			d.Current = c.Token
			drop = true
		} else {
			d.Tokens = slices.Delete(d.Tokens, index, index+1)
			if c.Token == d.Current {
				d.Current = ""
				drop = true
			}
		}
	case "approve", "reject":
		cand, ok := s.candidates[d.ID]
		if !ok || d.Bound != "" || d.Disabled || d.Current == "" || drop || !secure.Same(cand.Key, c.Key) || now.Sub(cand.At) > 5*time.Minute {
			return result, errChange
		}
		if c.Action == "approve" {
			d.Bound = c.Key
		} else {
			// Do not allow a rejected claimant to immediately replay a stolen token.
			i := d.find(d.Current)
			d.Tokens = slices.Delete(d.Tokens, i, i+1)
			d.Current = ""
		}
		drop = true
	case "pause", "resume", "disconnect", "unbind", "delete":
		if c.Action == "resume" {
			if d.Address != "" && s.ipRoutes != nil && !s.ipRoutes[d.Address] {
				return result, errChange
			}
			d.Disabled = false
		}
		if c.Action == "pause" {
			d.Disabled = true
		}
		if c.Action == "unbind" {
			d.Bound = ""
			d.Current = ""
			d.Tokens = nil
		}
		drop = true
	case "limits":
		if c.Rate < 0 || c.Rate > 1048576 || c.Streams < 1 || c.Streams > protocol.MaxStreams || !goodName(c.Name) {
			return result, errChange
		}
		drop = drop || d.Rate != c.Rate || d.Streams != c.Streams
		d.Rate = c.Rate
		d.Streams = c.Streams
		d.Name = c.Name
	default:
		return result, errChange
	}
	if drop {
		if err := secure.CreateOnce(s.path+".changing", []byte(d.ID)); err != nil {
			s.haltLocked()
			return Issued{}, errors.New("无法记录授权变更，已停用转发")
		}
		d.Epoch++
		delete(s.candidates, d.ID)
		if l := s.online[d.ID]; l != nil {
			s.dropLocked(l)
		}
	}
	if c.Action == "delete" {
		delete(s.db.Devices, d.ID)
		s.db.Retired = append(s.db.Retired, d.Access)
		if d.Address != "" {
			s.db.Retired = append(s.db.Retired, d.Address)
		}
	} else {
		s.db.Devices[d.ID] = d
	}
	if c.Action != "issue" && c.Action != "create" && c.Action != "revoke" && c.Action != "rotate" {
		c.Token = ""
	}
	if err := s.saveLocked(Event{Action: c.Action, Actor: s.db.Admin.Name, Device: d.ID, Token: c.Token, IP: ip}); err != nil {
		return Issued{}, err
	}
	if drop {
		if e := os.Remove(s.path + ".changing"); e != nil {
			s.haltLocked()
			return Issued{}, errors.New("授权恢复记录未清除，转发已停止")
		}
	}
	result.ID = d.ID
	result.URL = protocol.URL(s.address(d))
	return result, nil
}
