package secure

import (
	"strings"
	"testing"
)

func TestDiagnosticSecrets(t *testing.T) {
	for _, v := range []string{"PASSWORD : ", `{"password":`, "--password ", "proxy http://host:8080?key=", "https://", "token: ",
		"authORIZATION: Basic ", "ssh-ed25519 AAAA", "Bearer ", "API_Key=", "one time OTP ", "命令中包含密码 ", "短信验证码 ",
		"PRIVATE KEY ", "COMMAND = ", "abc:pass@addr ", "Set-Cookie: ", "credentials ", strings.Repeat("x", 96)} {
		if got := Diagnostic(v + "do-not-show"); got != HiddenDiagnostic {
			t.Errorf("%q leaked", v)
		}
	}
	text := Journal([]byte("cannot load\u202edisk\r\npassword: do-not-show\n\ndpkg: error 3\x00here\n"))
	if strings.Contains(text, "do-not-show") || strings.ContainsAny(text, "\u202e\r\x00") || !strings.Contains(text, "dpkg: error 3 here") {
		t.Fatal(text)
	}
}
