package host

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

var errPoolLabel = errors.New("显示名称可含 1 至 40 个文字、数字、空格、点、括号、中点、短横线或下划线，至少含一个文字或数字")

func validPoolLabel(name string) bool {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 40 || strings.TrimSpace(name) != name {
		return false
	}
	hasText := false
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			hasText = true
			continue
		}
		if !strings.ContainsRune(" .·_()-（）", r) && !unicode.IsMark(r) {
			return false
		}
	}
	return hasText
}

// Labels never participate in paths, MD/ZFS volume names or mount identity.
func distinctPoolLabel(vs []Volume, name, label string, edit bool) error {
	if label != "" && !validPoolLabel(label) {
		return errPoolLabel
	}
	for _, v := range vs {
		if edit && name == v.Name {
			continue
		}
		for _, k := range []string{name, label} {
			if k != "" && (strings.EqualFold(k, v.Name) || strings.EqualFold(k, v.DisplayName)) {
				return errors.New("显示名称或内部标识已被其他存储池使用")
			}
		}
	}
	return nil
}

func (v Volume) LabelVersion() string {
	return secure.Digest(v.RegistrationID() + "\x00" + v.DisplayName)
}
func checkPoolLabel(vs []Volume, r Request) (int, error) {
	if err := distinctPoolLabel(vs, r.Name, r.DisplayName, true); err != nil {
		return -1, err
	}
	for i, v := range vs {
		if v.Name == r.Name && v.LabelVersion() == r.Token {
			return i, nil
		}
	}
	return -1, errors.New("存储池登记或名称已变化，请刷新重试")
}
func (m *Machine) renamePool(r Request) error {
	vs, err := m.savedVolumes()
	if err != nil {
		return err
	}
	i, err := checkPoolLabel(vs, r)
	if err != nil {
		return err
	}
	v := vs[i]
	v.DisplayName = r.DisplayName
	return secure.Save(m.recordFile(v.Name), v)
}
