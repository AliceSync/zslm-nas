package appliance

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

func (m *Engine) consoleFile(name string) string {
	return m.path("/run/zslm-nas-agent/console/" + name)
}

const expiryLayout = "20060102150405Z"
const consoleOpts = `from="127.0.0.1",restrict,pty,expiry-time="`

// Only root can modify the second AuthorizedKeysFile. Keep a bounded set of
// recently issued keys for concurrently opening terminals. sshd independently
// enforces expiry even if this process exits before cleanup.
func (m *Engine) consoleKey(ctx context.Context, id identity, pub string) error {
	k, err := validKey(pub)
	if err != nil || k == "" || !id.Enabled || id.UID < 1000 || Login(id.Owner) != id.Name || !m.locked(ctx) {
		return os.ErrPermission
	}
	now := time.Now().UTC()
	path := m.consoleFile(id.Name)
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	old := activeKeys(string(b), now)
	if len(old) >= 12 {
		return fmt.Errorf("打开终端过于频繁，请稍后再试")
	}
	line := consoleOpts + now.Add(30*time.Second).Format(expiryLayout) + `" ` + k
	if err = publicFile(path, []byte(strings.Join(append(old, line), "\n")+"\n")); err != nil {
		return err
	}
	time.AfterFunc(32*time.Second, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		data, e := os.ReadFile(path)
		if e == nil && len(activeKeys(string(data), time.Now().UTC())) == 0 {
			_ = os.Remove(path)
		}
	})
	return nil
}
func activeKeys(data string, now time.Time) []string {
	var good []string
	for _, line := range strings.Split(data, "\n") {
		tail, ok := strings.CutPrefix(line, consoleOpts)
		if !ok {
			continue
		}
		date, k, ok := strings.Cut(tail, `" `)
		if !ok {
			continue
		}
		until, err := time.Parse(expiryLayout, date)
		if err != nil || !until.After(now) || until.After(now.Add(31*time.Second)) {
			continue
		}
		normalized, err := validKey(k)
		if err == nil && normalized != "" && normalized == k {
			good = append(good, line)
		}
	}
	return good
}
