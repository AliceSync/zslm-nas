package notify

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Event struct {
	Transition string    `json:"-"` // distinguishes new snapshots of the same alert
	Tab        string    `json:"tab,omitempty"`
	JobID      string    `json:"jobId,omitempty"`
	ID         string    `json:"id"`
	Time       time.Time `json:"time"`
	Category   string    `json:"category"`
	App        string    `json:"app"`
	Title      string    `json:"title"`
	Detail     string    `json:"detail"`
	Level      string    `json:"level"`
	User       string    `json:"user"` // empty means administrators only
}
type Delivery struct {
	At      time.Time `json:"at"`
	Success bool      `json:"success"`
	Attempt int       `json:"attempt"`
}
type job struct {
	ID      string
	User    string
	Channel string
	Version uint64
	Attempt int
	Next    time.Time
	Event   Event
}
type journal struct {
	History  []Event
	Seen     map[string]time.Time
	Jobs     []job
	Delivery map[string]Delivery
	Alerts   map[string]string
}
type saved struct {
	Profile
	Version uint64
}
type Transport interface {
	Deliver(context.Context, Mail, Channel, string, string) error
}

// Users returns only active users. Values indicate administrator status.
type Users func() map[string]bool
type Center struct {
	mu        sync.Mutex
	path, key string
	box       cipher.AEAD
	profiles  map[string]saved
	book      journal
	users     Users
	sender    Transport
	running   map[string]bool
	ready     chan struct{}
}

var purpose = []byte("zslm-nas/notifications/v1")

func Open(dir string, users Users, sender Transport) (*Center, error) {
	c, e := openCenter(dir, users, sender)
	if e != nil {
		return nil, e
	}
	return c, nil
}

func newJournal() journal {
	return journal{Seen: map[string]time.Time{}, Delivery: map[string]Delivery{}, Alerts: map[string]string{}}
}

// OpenForWeb always supplies a usable in-memory inbox. A broken queue never
// replays partially decoded jobs. If the encrypted profiles cannot be read,
// prevent enrollment, edits and delivery rather than replacing the account keys.
func OpenForWeb(dir string, users Users, sender Transport) (*Center, error) {
	c, e := openCenter(dir, users, sender)
	if e == nil {
		return c, nil
	}
	if c == nil {
		c = &Center{users: users, profiles: map[string]saved{}, running: map[string]bool{}, ready: make(chan struct{}, 4)}
	}
	c.path = ""
	c.book = newJournal()
	return c, e
}

func (c *Center) HasProfiles() bool { return c.box != nil }
func openCenter(dir string, users Users, sender Transport) (*Center, error) {
	dir = filepath.Join(dir, "notifications")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if st, e := os.Lstat(dir); e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return nil, os.ErrPermission
	}
	c := &Center{path: filepath.Join(dir, "history.json"), key: filepath.Join(dir, "accounts.box"), users: users, sender: sender,
		profiles: map[string]saved{}, running: map[string]bool{}, ready: make(chan struct{}, 4)}
	keyFile := filepath.Join(dir, "secret")
	b, err := private(keyFile, 32)
	if os.IsNotExist(err) {
		if _, e := os.Lstat(c.key); !os.IsNotExist(e) {
			return nil, errors.New("通知配置密钥缺失，请恢复备份")
		}
		b = make([]byte, 32)
		rand.Read(b)
		err = secure.CreateOnce(keyFile, b)
	}
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(b)
	if err != nil {
		return nil, err
	}
	if c.box, err = cipher.NewGCMWithRandomNonce(block); err != nil {
		return nil, err
	}
	if sealed, e := private(c.key, 32<<20); e == nil {
		plain, e := c.box.Open(nil, nil, sealed, purpose)
		if e != nil || secure.Decode(bytes.NewReader(plain), &c.profiles) != nil || c.profiles == nil {
			return nil, errors.New("通知配置校验失败，请恢复备份")
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	c.book = newJournal()
	if b, e := private(c.path, 12<<20); e == nil {
		if secure.Decode(bytes.NewReader(b), &c.book) != nil || c.book.Seen == nil || c.book.Delivery == nil || c.book.Alerts == nil || len(c.book.Jobs) > 2048 || len(c.book.History) > 1024 {
			return c, errors.New("通知队列损坏")
		}
	} else if !os.IsNotExist(e) {
		return c, e
	}
	return c, nil
}
func private(file string, max int64) ([]byte, error) {
	st, err := os.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > max {
		return nil, os.ErrPermission
	}
	return os.ReadFile(file)
}

func (c *Center) Profile(user string) Profile {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.profiles[user].Profile.Clone()
}
func (c *Center) Update(user string, fn func(*Profile) error) error {
	if !c.HasProfiles() {
		return errors.New("通知配置暂不可用，请检查密钥和配置文件")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	admin, ok := c.users()[user]
	if !ok {
		return os.ErrPermission
	}
	old, has := c.profiles[user]
	p := old.Profile.Clone()
	if err := fn(&p); err != nil {
		return err
	}
	if p.Mail != (Mail{}) {
		// After a demotion existing administrator-only settings are inert.
		// Allow their owner to remove or replace them individually without
		// granting the ability to use or change them while restricted.
		if err := p.Mail.Validate(admin); err != nil && (p.Mail != old.Mail || p.Mail.Validate(true) != nil) {
			return err
		}
	}
	if len(p.Channels) > 12 {
		return os.ErrInvalid
	}
	seen := map[string]bool{}
	for _, ch := range p.Channels {
		if ch.ID == "" || seen[ch.ID] {
			return os.ErrInvalid
		}
		seen[ch.ID] = true
		if err := ch.Validate(admin, p.Mail.Validate(admin) == nil); err != nil {
			prev, exists := old.Channel(ch.ID)
			if !exists || !reflect.DeepEqual(prev, ch) || ch.Validate(true, p.Mail.Email != "") != nil {
				return err
			}
		}
	}
	c.profiles[user] = saved{p.Clone(), old.Version + 1}
	plain, err := json.Marshal(c.profiles)
	if err == nil && len(plain) > 30<<20 {
		err = errors.New("通知配置总量超限")
	}
	if err == nil {
		err = secure.Replace(c.key, c.box.Seal(nil, nil, plain, purpose))
	}
	if err != nil {
		if has {
			c.profiles[user] = old
		} else {
			delete(c.profiles, user)
		}
		return err
	}
	// Keep retries for unrelated destinations. Never forward old jobs to a
	// changed channel, even if its ID is unchanged. If either file went stale
	// before a restart the version mismatch must still fail closed.
	unchanged := map[string]bool{}
	for _, ch := range old.Channels {
		if next, ok := p.Channel(ch.ID); ok && reflect.DeepEqual(ch, next) &&
			(ch.Kind != "mail" || p.Mail == old.Mail) {
			unchanged[ch.ID] = true
		} else {
			delete(c.book.Delivery, user+"/"+ch.ID)
		}
	}
	c.book.Jobs = slices.DeleteFunc(c.book.Jobs, func(j job) bool {
		return j.User == user && (!unchanged[j.Channel] || j.Version != old.Version)
	})
	for i := range c.book.Jobs {
		if j := &c.book.Jobs[i]; j.User == user {
			j.Version = old.Version + 1
		}
	}
	c.persist()
	return nil
}
func (c *Center) persist() {
	if c.path == "" {
		return
	}
	if err := secure.Save(c.path, c.book); err != nil {
		log.Print("通知记录未写入，请检查系统盘空间与权限")
	}
}
func (c *Center) Deliveries(user string) map[string]Delivery {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]Delivery{}
	for _, ch := range c.profiles[user].Channels {
		if d, ok := c.book.Delivery[user+"/"+ch.ID]; ok {
			out[ch.ID] = d
		}
	}
	return out
}
func (c *Center) Test(ctx context.Context, user, id string) error {
	if !c.HasProfiles() || c.sender == nil {
		return errors.New("通知服务暂不可用，请联系管理员")
	}
	p := c.Profile(user)
	ch, ok := p.Channel(id)
	admin, active := c.users()[user]
	if !ok || !active || ch.Validate(admin, p.Mail.Email != "") != nil || ch.Kind == "mail" && p.Mail.Validate(admin) != nil {
		return os.ErrPermission
	}
	err := c.sender.Deliver(ctx, p.Mail, ch, "作死Nas · 测试通知", "此消息由你的通知设置发送。")
	c.mu.Lock()
	defer c.mu.Unlock()
	current := c.profiles[user]
	if next, ok := current.Channel(id); ok && reflect.DeepEqual(next, ch) &&
		(ch.Kind != "mail" || current.Mail == p.Mail) {
		c.book.Delivery[user+"/"+id] = Delivery{At: time.Now(), Success: err == nil, Attempt: 1}
		c.persist()
	}
	return err
}
func (c *Center) SendCode(ctx context.Context, m Mail, code, purpose string) error {
	if !c.HasProfiles() || c.sender == nil {
		return errors.New("邮件服务暂不可用，请联系管理员")
	}
	return c.sender.Deliver(ctx, m, Channel{Kind: "mail"}, "作死Nas · "+purpose, "验证码 "+code+"，10 分钟内有效。请勿转发。如果没有发起此操作，请忽略。")
}

func (c *Center) Inbox(user string, admin bool, limit int) ([]Event, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := []Event{}
	unread := 0
	for i := len(c.book.History) - 1; i >= 0; i-- {
		ev := c.book.History[i]
		if ev.User == user || ev.User == "" && admin {
			if len(list) < limit {
				list = append(list, ev)
			}
			if ev.Time.After(c.book.Seen[user]) {
				unread++
			}
		}
	}
	return list, unread
}
func (c *Center) Read(user string, admin bool, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ev := range c.book.History {
		if ev.ID == id && (ev.User == user || ev.User == "" && admin) {
			if ev.Time.After(c.book.Seen[user]) {
				c.book.Seen[user] = ev.Time
				c.persist()
			}
			return nil
		}
	}
	return os.ErrNotExist
}
func (c *Center) Publish(ev Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.enqueue(ev) {
		c.persist()
	}
}
func (c *Center) enqueue(ev Event) bool {
	users := c.users()
	if _, ok := users[ev.User]; ev.User != "" && !ok {
		return false
	}
	if !clean(ev.Title, 180) || !clean(ev.Detail, 1024) || !slices.Contains(categories, ev.Category) {
		return false
	}
	ev.Time = time.Now().UTC()
	ev.ID = secure.Random(12)
	// Download and application callbacks deliberately omit file names and
	// user-provided text. Equal messages can represent distinct finished jobs.
	merge := ev.Transition == "" && ev.Category != "download" && !(ev.Category == "app" && ev.User != "")
	for i := len(c.book.History) - 1; merge && i >= 0; i-- {
		old := c.book.History[i]
		if ev.Time.Sub(old.Time) > 30*time.Second {
			break
		}
		if old.JobID == ev.JobID && old.User == ev.User && old.Title == ev.Title && old.Detail == ev.Detail && old.Category == ev.Category && old.Level == ev.Level {
			return false
		}
	}
	if len(c.book.History) >= 1024 {
		c.book.History = slices.Delete(c.book.History, 0, 1)
	}
	c.book.History = append(c.book.History, ev)
	for user, p := range c.profiles {
		admin, ok := users[user]
		if !ok || ev.User == "" && !admin || ev.User != "" && user != ev.User {
			continue
		}
		for _, ch := range p.Channels {
			if !ch.Enabled || !slices.Contains(ch.Events, ev.Category) || ch.Validate(admin, ch.Kind == "mail" && p.Mail.Validate(admin) == nil) != nil {
				continue
			}
			if len(c.book.Jobs) >= 2048 {
				log.Print("推送队列已满，已保留站内通知")
				return true
			}
			c.book.Jobs = append(c.book.Jobs, job{ID: secure.Random(12), User: user, Channel: ch.ID, Version: p.Version, Event: ev})
			c.wake()
		}
	}
	return true
}
func (c *Center) wake() {
	select {
	case c.ready <- struct{}{}:
	default:
	}
}

// Alerts is fed a complete hardware/software snapshot. Remember transitions
// across a service restart instead of pushing on every dashboard poll.
func (c *Center) Alerts(rows []Event) []Event {
	return c.transitions(rows, false)
}

// Updates can be polled even when no storage is mounted. The two independent
// snapshots must not clear one another's persisted transition markers.
func (c *Center) Updates(rows []Event) []Event {
	return c.transitions(rows, true)
}
func (c *Center) transitions(rows []Event, updates bool) []Event {
	var transitions []Event
	c.mu.Lock()
	defer c.mu.Unlock()
	next := map[string]string{}
	const prefix = "updates/"
	for k, v := range c.book.Alerts {
		if strings.HasPrefix(k, prefix) != updates {
			next[k] = v
		}
	}
	changed := false
	for _, ev := range rows {
		k := ev.Category + "/" + ev.Title
		if ev.JobID != "" {
			k += "/" + ev.JobID
		}
		if updates {
			k = prefix + k + "/" + ev.Transition
		}
		next[k] = ev.Level
		if c.book.Alerts[k] != ev.Level {
			changed = true
			transitions = append(transitions, ev)
			c.enqueue(ev)
		}
	}
	if changed || len(next) != len(c.book.Alerts) {
		c.book.Alerts = next
		c.persist()
	}
	return transitions
}

func (c *Center) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			for ctx.Err() == nil {
				if c.process(ctx) {
					continue
				}
				select {
				case <-c.ready:
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		})
	}
	wg.Wait()
}
func (c *Center) take() (job, Profile, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, j := range c.book.Jobs {
		if !c.running[j.ID] && !j.Next.After(time.Now()) {
			c.running[j.ID] = true
			p := c.profiles[j.User]
			if j.Version != p.Version {
				return j, Profile{}, true
			}
			return j, p.Profile.Clone(), true
		}
	}
	return job{}, Profile{}, false
}
func (c *Center) process(ctx context.Context) bool {
	j, p, ok := c.take()
	if !ok {
		return false
	}
	ch, exists := p.Channel(j.Channel)
	admin, active := c.users()[j.User]
	valid := exists && active && (admin || j.Event.User == j.User) && ch.Enabled && ch.Validate(admin, p.Mail.Email != "") == nil && (ch.Kind != "mail" || p.Mail.Validate(admin) == nil)
	var err error
	if valid {
		err = c.sender.Deliver(ctx, p.Mail, ch, "作死Nas · "+j.Event.Title, j.Event.Detail)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.running, j.ID)
	if ctx.Err() != nil && err != nil {
		return false
	}
	idx := slices.IndexFunc(c.book.Jobs, func(v job) bool { return v.ID == j.ID })
	if idx < 0 {
		return true
	}
	j.Attempt++
	if valid {
		c.book.Delivery[j.User+"/"+j.Channel] = Delivery{At: time.Now(), Success: err == nil, Attempt: j.Attempt}
	}
	if err != nil && j.Attempt < 3 {
		// An unrelated channel edit may have advanced this job while in flight.
		j.Version = c.book.Jobs[idx].Version
		j.Next = time.Now().Add(time.Minute * time.Duration(j.Attempt*j.Attempt))
		c.book.Jobs[idx] = j
	} else {
		c.book.Jobs = slices.Delete(c.book.Jobs, idx, idx+1)
	}
	c.persist()
	return true
}
