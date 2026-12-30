package secure

import (
	"regexp"
	"strings"
	"unicode"
)

// Diagnostics are presented as plain text to administrators only. Reject
// potentially sensitive records as a whole instead of trying to identify
// where a password, URL query string or command argument ends.
var confidential = regexp.MustCompile(`(?i)(authorization|proxy-auth|password|passwd|passphrase|credential|secret|bearer|ssh-(rsa|ed25519) [A-Za-z0-9+]|private[ _-]?key|token|cookie|\botp\b|totp|verification[ _-]?code|验证码|口令|[a-z][a-z0-9+.-]{1,18}://|command\s*[:=]|cmdline\s*[:=]|[a-z0-9_-]+:[^ ]+@|密码|令牌|密钥|api[_-]?key|[a-z0-9+/=_-]{52,})`)

const HiddenDiagnostic = "已隐藏可能包含凭据的记录"

func Diagnostic(s string) string {
	if len(s) > 4096 || confidential.MatchString(s) {
		return HiddenDiagnostic
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func Journal(data []byte) string {
	var b strings.Builder
	for _, raw := range strings.Split(string(data), "\n") {
		if b.Len() > 192<<10 {
			break
		}
		line := Diagnostic(raw)
		if line != "" {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
