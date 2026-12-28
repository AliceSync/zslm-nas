package appliance

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestInventory(t *testing.T) {
	m := harness(t)
	if e := publicFile(m.path("/proc/sys/kernel/osrelease"), []byte("6.12.0-test\n")); e != nil {
		t.Fatal(e)
	}
	inv, e := m.inventory(t.Context())
	if e != nil || inv.Baseline || inv.Kernel != "6.12.0-test" || len(inv.Items) != 1 || inv.Items[0].Name != "linux-image-amd64" {
		t.Fatal(inv, e)
	}
	base := m.path(initialPackages)
	if e := publicFile(base, []byte("old-firmware:amd64\t1:2.3-1~deb13u1\nlinux-image-amd64\t6.11\n")); e != nil {
		t.Fatal(e)
	}
	inv, e = m.inventory(t.Context())
	want := []InstalledPackage{{"linux-image-amd64", "6.12", "6.11"}, {"old-firmware:amd64", "", "1:2.3-1~deb13u1"}}
	if e != nil || !inv.Baseline || !slices.Equal(inv.Items, want) {
		t.Fatal(inv, e)
	}
	for _, c := range m.calls {
		if c[0] != "/usr/bin/dpkg-query" {
			t.Fatal("unexpected command", c)
		}
	}
	if e := os.Chmod(base, 0664); e != nil {
		t.Fatal(e)
	}
	if _, e = m.inventory(t.Context()); !errors.Is(e, errInventory) {
		t.Fatal("writable baseline")
	}
	if e := os.Rename(base, base+".save"); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(base+".save", base); e != nil {
		t.Fatal(e)
	}
	if _, e = m.inventory(t.Context()); !errors.Is(e, errInventory) {
		t.Fatal("symlink baseline")
	}
	m.fail = "dpkg-query"
	if _, e = m.inventory(t.Context()); e == nil {
		t.Fatal("failed query became empty inventory")
	}
}

func TestVersionsRejectInvalid(t *testing.T) {
	for _, s := range []string{"", "abc\t", "abc\t1\nabc\t2", "--invalid\t2", "hello\t1\nbad", "ab\t1\t2", "ab\t<script>", "ab\t" + strings.Repeat("1", 257)} {
		if _, e := parseVersions(s, false); e == nil {
			t.Errorf("accepted malformed record %q", s)
		}
	}
	if _, e := parseVersions("test\t1", true); e == nil {
		t.Fatal("missing status")
	}
}
