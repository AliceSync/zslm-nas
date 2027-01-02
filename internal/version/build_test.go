package version

import (
	"strings"
	"testing"
)

func TestBuildStamp(t *testing.T) {
	old := stamp
	t.Cleanup(func() { stamp = old })
	stamp = "1798761600." + strings.Repeat("a", 40) + "-dirty." + strings.Repeat("b", 64)
	b := Current()
	if b.At != "2027-01-01T00:00:00Z" || b.ID != "20270101.000000-bbbbbbbbbbbb" || b.Source != strings.Repeat("b", 64) || !strings.HasSuffix(b.Revision, "-dirty") || b.Go == "" || b.Target == "" {
		t.Fatal(b)
	}
}
