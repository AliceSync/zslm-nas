package ups

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The only two application commands implemented here read a bounded
// snapshot. Never forward a browser-supplied command or a device reply.
type Reading struct {
	Status  string   `json:"status"`
	Battery bool     `json:"battery"`
	Low     bool     `json:"low"`
	Inhibit bool     `json:"inhibit"`
	Replace bool     `json:"replace"`
	Model   string   `json:"model,omitempty"`
	Charge  *float64 `json:"charge,omitempty"`
	Load    *float64 `json:"load,omitempty"`
	Runtime *float64 `json:"runtime,omitempty"`
}

var invalid = errors.New("NUT 状态缺失、过期或不完整")
var flags = []string{"OL", "OB", "LB", "RB", "CHRG", "DISCHRG", "BYPASS", "OFF", "OVER", "TRIM", "BOOST", "FSD", "ALARM", "CAL", "TEST", "COMM", "HB"}

func number(text string, max float64) *float64 {
	if text == "" || len(text) > 16 {
		return nil
	}
	n, e := strconv.ParseFloat(text, 64)
	if e != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > max {
		return nil
	}
	return &n
}
func parse(d map[string]string) (Reading, error) {
	var r Reading
	parts := strings.Fields(d["ups.status"])
	if len(parts) > 16 || len(parts) == 0 {
		return r, invalid
	}
	online := slices.Contains(parts, "OL")
	r.Battery = slices.Contains(parts, "OB")
	if r.Battery == online {
		return Reading{}, invalid
	}
	for _, part := range parts {
		if !slices.Contains(flags, part) {
			return Reading{}, invalid
		}
		if slices.Contains([]string{"BYPASS", "OFF", "CAL", "TEST", "COMM"}, part) {
			r.Inhibit = true
		}
	}
	r.Status = strings.Join(parts, " ")
	r.Low = slices.Contains(parts, "LB")
	r.Replace = slices.Contains(parts, "RB")
	r.Model = strings.TrimSpace(d["ups.mfr"] + " " + d["ups.model"])
	r.Charge = number(d["battery.charge"], 100)
	r.Load = number(d["ups.load"], 1000)
	r.Runtime = number(d["battery.runtime"], 31536000)
	return r, nil
}

func parseList(src io.Reader, driver bool, name string) (Reading, error) {
	scan := bufio.NewScanner(io.LimitReader(src, 128<<10))
	scan.Buffer(make([]byte, 4096), 4096)
	vars := map[string]string{}
	prefix, end := "SETINFO ", "DUMPDONE"
	if !driver {
		if !scan.Scan() || scan.Text() != "BEGIN LIST VAR "+name {
			return Reading{}, invalid
		}
		prefix, end = "VAR "+name+" ", "END LIST VAR "+name
	}
	for scan.Scan() {
		line := scan.Text()
		if line == end {
			return parse(vars)
		}
		if line == "DATASTALE" || strings.HasPrefix(line, "ERR ") {
			break
		}
		if !strings.HasPrefix(line, prefix) {
			if driver {
				continue
			}
			break
		}
		key, raw, ok := strings.Cut(strings.TrimPrefix(line, prefix), " ")
		if !ok {
			break
		}
		switch key {
		case "ups.mfr", "ups.model", "ups.status", "battery.charge", "battery.runtime", "ups.load":
			if _, duplicate := vars[key]; duplicate {
				return Reading{}, invalid
			}
			if len(raw) < 2 || len(raw) > 256 || raw[0] != '"' || raw[len(raw)-1] != '"' {
				return Reading{}, invalid
			}
			value, err := strconv.Unquote(raw)
			if err != nil || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) != -1 {
				return Reading{}, invalid
			}
			vars[key] = value
		}
	}
	return Reading{}, invalid
}

func ReadDriver(c net.Conn) (Reading, error) {
	if e := c.SetDeadline(time.Now().Add(3 * time.Second)); e != nil {
		return Reading{}, e
	}
	if _, e := io.WriteString(c, "DUMPALL\n"); e != nil {
		return Reading{}, invalid
	}
	return parseList(c, true, "")
}
func ReadNetwork(ctx context.Context, p Policy) (Reading, error) {
	if e := p.Validate(); e != nil || p.Mode != "network" {
		return Reading{}, errors.New("NUT 网络端点无效")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(p.Host, "3493"))
	if e != nil {
		return Reading{}, errors.New("无法连接 NUT 服务，请检查地址、端口 3493 和访问规则")
	}
	defer c.Close()
	return readServer(ctx, c, p)
}

func readServer(ctx context.Context, c net.Conn, p Policy) (Reading, error) {
	if e := c.SetDeadline(time.Now().Add(4 * time.Second)); e != nil {
		return Reading{}, e
	}
	if p.TLS {
		cfg, e := p.TLSConfig()
		if e != nil {
			return Reading{}, e
		}
		if _, e = io.WriteString(c, "STARTTLS\n"); e != nil {
			return Reading{}, invalid
		}
		// Read only the exact ACK. Never downgrade to plaintext on TLS failure.
		var response [12]byte
		if _, e = io.ReadFull(c, response[:]); e != nil || string(response[:]) != "OK STARTTLS\n" {
			return Reading{}, errors.New("NUT 服务未接受 STARTTLS")
		}
		client := tls.Client(c, cfg)
		if e = client.HandshakeContext(ctx); e != nil {
			return Reading{}, errors.New("无法验证 NUT TLS 证书，请检查域名、CA 和时间")
		}
		c = client
	}
	if _, e := fmt.Fprintf(c, "LIST VAR %s\n", p.Name); e != nil {
		return Reading{}, invalid
	}
	return parseList(c, false, p.Name)
}
