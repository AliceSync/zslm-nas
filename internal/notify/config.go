// Package notify implements per-user SMTP verification and opt-in push
// channels. Secrets never enter the audit stream or an app's runtime.
package notify

import (
	"errors"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

var categories = []string{"security", "app", "download", "storage", "update", "system", "network", "service", "file"}

type Mail struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Mode   string `json:"mode"` // tls or starttls
	User   string `json:"user"`
	Secret string `json:"secret,omitempty"`
	From   string `json:"from"`
	Email  string `json:"email"`
	LAN    bool   `json:"lan,omitempty"`
}

type Channel struct {
	ID      string   `json:"id,omitempty"`
	Label   string   `json:"label"`
	Kind    string   `json:"kind"`
	URL     string   `json:"url,omitempty"`
	Token   string   `json:"token,omitempty"`
	Topic   string   `json:"topic,omitempty"`
	LAN     bool     `json:"lan,omitempty"`
	Enabled bool     `json:"enabled"`
	Events  []string `json:"events"`
}
type Profile struct {
	Mail     Mail      `json:"mail"`
	Channels []Channel `json:"channels"`
}

func (p Profile) Clone() Profile {
	p.Channels = slices.Clone(p.Channels)
	for i := range p.Channels {
		p.Channels[i].Events = slices.Clone(p.Channels[i].Events)
	}
	return p
}
func (p Profile) Public() Profile {
	p = p.Clone()
	p.Mail.Secret = ""
	for i := range p.Channels {
		p.Channels[i].Token = ""
		p.Channels[i].Topic = ""
	}
	return p
}

// Restricted reports saved destinations the current role may no longer use.
func (p Profile) Restricted(admin bool) map[string]bool {
	ids := map[string]bool{}
	mailOK := p.Mail.Validate(admin) == nil
	if p.Mail.Email != "" && !mailOK {
		ids["mailbox"] = true
	}
	for _, ch := range p.Channels {
		if ch.Validate(admin, mailOK) != nil {
			ids[ch.ID] = true
		}
	}
	return ids
}

func clean(s string, n int) bool {
	return len(s) <= n && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}
func address(s string) bool {
	a, e := mail.ParseAddress(s)
	if e != nil || a.Address != s || !clean(s, 254) || strings.ContainsAny(s, " <>\\\"()") || strings.IndexFunc(s, func(r rune) bool { return r > 126 }) >= 0 {
		return false
	}
	_, domain, ok := strings.Cut(s, "@")
	return ok && netcfg.Name(strings.ToLower(domain)) && strings.Contains(domain, ".")
}
func (m Mail) Validate(admin bool) error {
	if m.LAN && !admin || !netcfg.Host(m.Host) || !clean(m.Host, 253) || !address(m.From) || !address(m.Email) {
		return errors.New("请检查 SMTP 主机名、发件人和收件邮箱地址")
	}
	if m.Mode != "tls" && m.Mode != "starttls" || m.Port != 25 && m.Port != 465 && m.Port != 587 && (m.Port < 1024 || m.Port > 65535) {
		return errors.New("需要 TLS 或 STARTTLS 及有效的 SMTP 端口")
	}
	if (m.User == "") != (m.Secret == "") || !clean(m.User, 254) || !clean(m.Secret, 1024) {
		return errors.New("SMTP 用户名和授权密码需要一起填写或留空")
	}
	return nil
}

var topic = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (c Channel) Validate(admin bool, email bool) error {
	if c.LAN && !admin || c.ID != "" && !secure.Hex(c.ID, 12) || !clean(c.Label, 96) || strings.TrimSpace(c.Label) == "" || len(c.Events) == 0 || len(c.Events) > len(categories) {
		return errors.New("请填写渠道名称并选择事件")
	}
	for i, k := range c.Events {
		if !slices.Contains(categories, k) || slices.Index(c.Events, k) != i || !admin && !slices.Contains(categories[:3], k) && k != "file" {
			return errors.New("无效的通知事件")
		}
	}
	if c.Kind == "mail" {
		if !email || c.URL != "" || c.Token != "" || c.Topic != "" || c.LAN {
			return errors.New("请先完成邮箱验证")
		}
		return nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || !clean(c.URL, 512) || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(c.URL, "#") || !netcfg.Host(u.Hostname()) || u.Port() != "" && !netcfg.Port(u.Port()) ||
		u.RawPath != "" || strings.ContainsAny(u.Path, "\\%") || strings.Contains(u.Path, "..") || strings.HasSuffix(u.Host, ":") {
		return errors.New("请输入 HTTPS 服务根地址，不含密钥、参数或片段")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() && !c.LAN) {
		return netcfg.ErrPolicy
	}
	if !clean(c.Token, 1024) || strings.ContainsAny(c.Token, " \t") {
		return errors.New("无效的推送令牌")
	}
	switch c.Kind {
	case "bark", "gotify":
		if c.Token == "" || c.Topic != "" {
			return errors.New("请填写设备密钥或应用令牌")
		}
	case "ntfy":
		if !topic.MatchString(c.Topic) {
			return errors.New("请填写有效的 ntfy 主题")
		}
	default:
		return errors.New("不支持的通知渠道")
	}
	return nil
}

func (p Profile) Channel(id string) (Channel, bool) {
	for _, c := range p.Channels {
		if c.ID == id {
			return c, true
		}
	}
	return Channel{}, false
}
func (p *Profile) Set(c Channel, admin bool) error {
	idx := -1
	if c.ID == "" {
		if len(p.Channels) >= 12 {
			return errors.New("每个账户最多 12 个推送渠道")
		}
		c.ID = secure.Random(12)
	} else {
		idx = slices.IndexFunc(p.Channels, func(x Channel) bool { return x.ID == c.ID })
		if idx < 0 {
			return errors.New("渠道不存在，请刷新")
		}
		old := p.Channels[idx]
		// Never send a saved credential to a changed destination.
		if old.Kind == c.Kind && old.URL == c.URL && old.LAN == c.LAN {
			if c.Token == "" {
				c.Token = old.Token
			}
			if c.Topic == "" {
				c.Topic = old.Topic
			}
		}
	}
	if err := c.Validate(admin, p.Mail.Email != ""); err != nil {
		return err
	}
	if idx < 0 {
		p.Channels = append(p.Channels, c)
	} else {
		p.Channels[idx] = c
	}
	return nil
}
