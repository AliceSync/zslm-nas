package web

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Reaching the login page, losing a connection, or restarting only the Web
// process does not prove a reboot. Persist a digest of a single random tab
// ticket and compare the originating boot to the running kernel. The probe
// neither accepts a session as proof nor publishes machine or boot IDs.
type rebootReceipt struct {
	Ticket string `json:"ticket"`
	Boot   string `json:"boot"`
}
type rebootWatch struct {
	mu         sync.Mutex
	path, boot string
	receipt    rebootReceipt
	until      time.Time
}

func (b *rebootWatch) load(dir string) {
	b.path = filepath.Join(dir, "power-watch.json")
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.ReplaceAll(strings.TrimSpace(string(raw)), "-", "")
	if e != nil || !secure.Hex(id, 16) {
		return
	}
	b.boot = secure.Digest("zslm-nas:boot:" + id)
	var r rebootReceipt
	if err := secure.LoadBounded(b.path, &r, 1024); err == nil && secure.Hex(r.Ticket, 32) && secure.Hex(r.Boot, 32) {
		b.receipt = r
		b.until = time.Now().Add(30 * time.Minute)
	}
}
func (b *rebootWatch) arm(ticket string) error {
	if !secure.Hex(ticket, 24) {
		return os.ErrInvalid
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.boot == "" {
		return errors.New("无法读取本次系统启动标识，请核对内核接口")
	}
	r := rebootReceipt{secure.Digest(ticket), b.boot}
	if err := secure.Save(b.path, r); err != nil {
		return errors.New("无法记录重启进度，请检查系统盘")
	}
	b.receipt = r
	b.until = time.Now().Add(30 * time.Minute)
	return nil
}
func (b *rebootWatch) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.receipt = rebootReceipt{}
	_ = os.Remove(b.path)
}
func (b *rebootWatch) check(ticket string) (any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !secure.Hex(ticket, 24) || !time.Now().Before(b.until) || b.boot == "" || !secure.Same(b.receipt.Ticket, secure.Digest(ticket)) {
		return nil, os.ErrNotExist
	}
	return map[string]bool{"rebooted": b.receipt.Boot != b.boot}, nil
}
