package plugin

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestReportPagesStayWithinScope(t *testing.T) {
	l := fixture(t)
	ctx := t.Context()
	for i := range 116 {
		l.write(fmt.Sprintf("/main/user/alice/样本%03d.JPG", i), "one")
	}
	l.change("alice", "index", "run", 0)
	l.once("index")
	page := func(user, scan, q, flag string, offset int) (ReportPage, error) {
		return l.b.Page(ctx, user, "index", scan, q, flag, offset)
	}
	first, e := page("alice", "", "", "auto", 0)
	if e != nil || first.Count != 118 || first.Matches != 118 || len(first.Items) != 50 || first.Flagged || first.Scan == "" {
		t.Fatal(e, first.Count, first.Matches, len(first.Items))
	}
	second, e := page("alice", first.Scan, "", "0", 50)
	if e != nil || len(second.Items) != 50 || second.Items[0].Path == first.Items[0].Path || second.Offset != 50 {
		t.Fatal(e, second.Offset)
	}
	third, e := page("alice", first.Scan, "JpG", "0", 100)
	if e != nil || len(third.Items) != 16 || third.Matches != 116 {
		t.Fatal(e, third.Matches)
	}
	if f, e := page("alice", first.Scan, "样本107", "0", 0); e != nil || f.Matches != 1 || !strings.HasSuffix(f.Items[0].Path, "107.JPG") {
		t.Fatal(e, f.Matches)
	}
	if f, e := page("alice", first.Scan, "", "1", 0); e != nil || f.Matches != 0 {
		t.Fatal(e)
	}
	if _, e = page("alice", "", "", "0", 50); e == nil {
		t.Fatal("no snapshot")
	}
	if _, e = page("bob", first.Scan, "", "0", 0); e == nil {
		t.Fatal("private cached report")
	}
	stale := first.Scan
	l.change("alice", "index", "run", 0)
	l.once("index")
	if _, e = page("alice", stale, "", "0", 50); e == nil {
		t.Fatal("merged different scans")
	}
	if _, e = l.b.Export(ctx, "alice", "index", stale); e == nil {
		t.Fatal("export substituted latest scan")
	}
	latest, e := page("alice", "", "", "auto", 0)
	if e != nil || latest.Matches != 118 {
		t.Fatal(e)
	}
	c, stop := context.WithCancel(ctx)
	stop()
	if _, e = l.b.Page(c, "alice", "index", "", "", "0", 0); e == nil {
		t.Fatal("canceled search")
	}
	if e = l.store.Update(func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Path: "/main/user/alice/样本042.JPG", Subject: "user:alice", Deny: model.Browse})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = page("alice", latest.Scan, "样本042", "0", 0); e == nil {
		t.Fatal("access revocation ignored")
	}
}
func TestCachedPageRequiresLiveReport(t *testing.T) {
	l := fixture(t)
	l.change("alice", "dedup", "run", 0)
	l.once("dedup")
	p, e := l.b.Page(t.Context(), "alice", "dedup", "", "", "auto", 0)
	if e != nil || p.Matches != 1 || !p.Flagged {
		t.Fatal(e, p.Matches)
	}
	if e = os.Remove(l.b.file(l.store.Snapshot().Tool("alice", "dedup"))); e != nil {
		t.Fatal(e)
	}
	if _, e = l.b.Page(t.Context(), "alice", "dedup", p.Scan, "", "0", 0); e == nil {
		t.Fatal("deleted report was still visible")
	}
}

// Explicit opt-in, since a real directory populated to the full scan budget
// is expensive on persistent media. Run with TMPDIR pointing to tmpfs.
func TestIndexScanBudget(t *testing.T) {
	if os.Getenv("ZSLM_TEST_FULL_SCAN") != "1" {
		t.Skip("set ZSLM_TEST_FULL_SCAN=1 to create 50,000 empty files in TMPDIR")
	}
	l := fixture(t)
	dir := filepath.Join(filepath.Dir(l.b.dir), "main/data/user/alice")
	for i := 0; i < MaxEntries-2; i++ {
		f, e := os.OpenFile(filepath.Join(dir, fmt.Sprintf("相片%05d.jpg", i)), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if e := l.store.Update(func(s *model.State) error {
		for i := len(s.Rules); i < 4096; i++ {
			s.Rules = append(s.Rules, model.Rule{Subject: "user:alice", Path: fmt.Sprintf("/main/user/alice/目录%04d", i), Deny: model.Read})
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	l.change("alice", "index", "run", 0)
	l.once("index")
	page := func(scan, q string, n int) ReportPage {
		out, e := l.b.Page(t.Context(), "alice", "index", scan, q, "0", n)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	first := page("", "", 0)
	last := page(first.Scan, "", MaxEntries-50)
	if first.Count != MaxEntries || len(first.Items) != 50 || last.Offset != MaxEntries-50 || len(last.Items) != 50 || !strings.HasSuffix(last.Items[49].Path, "相片49997.jpg") {
		t.Fatal(first.Count, len(first.Items), last.Offset, len(last.Items))
	}
	if p := page(first.Scan, "相片49997", 0); p.Matches != 1 || p.Items[0].Path != last.Items[49].Path {
		t.Fatal("missing last result")
	}
	if p := page(first.Scan, "blocked", 0); p.Matches != 0 {
		t.Fatal("denied name in index")
	}
	l.write("/main/user/alice/再加一个", "1")
	l.change("alice", "index", "run", 0)
	if e := (worker{"index", l.c}).once(t.Context()); e == nil {
		t.Fatal("accepted oversized directory")
	}
	if s := l.status("alice", "index"); s.Status != "error" || !strings.Contains(s.Error, "50000") || s.Last == nil || s.Last.Scan != first.Scan {
		t.Fatal("incomplete scan replaced good report", s.Status, s.Error)
	}
	if p := page(first.Scan, "相片49997", 0); p.Matches != 1 {
		t.Fatal("lost complete report after overflow")
	}
}

func TestOptionalSubtreeOnlyNarrowsTool(t *testing.T) {
	l := fixture(t)
	const dir = "/main/user/alice/照片"
	ctx := t.Context()
	if err := l.fs.Mkdir("alice", dir); err != nil {
		t.Fatal(err)
	}
	l.write(dir+"/a.jpg", "data")
	set := func(user, id, p string, review bool) error {
		return l.b.SetSubtree(ctx, user, id, l.status(user, id).Token, p, review)
	}
	for _, v := range []struct{ user, p string }{
		{"bob", dir}, // an explicit read/write grant still isn't ownership
		{"alice", "/main/user/bob"},
		{"alice", "/main/public"},
		{"alice", "/main/user/alice/a"},
		{"alice", "/main/user/alice/does-not-exist"},
		{"alice", "/main/user/alice/blocked"},
		{"alice", dir + "/.."}, {"alice", "/"},
	} {
		if err := set(v.user, "index", v.p, true); err == nil {
			t.Fatal("accepted", v)
		}
	}
	l.change("alice", "verify", "run", 0)
	l.once("verify")
	first := l.report("alice", "verify")
	l.change("alice", "verify", "schedule", 15)
	if e := set("alice", "verify", dir, false); e == nil {
		t.Fatal("discarded report without review")
	}
	before := l.status("alice", "verify")
	if !before.Configured || before.Interval != 15 || before.Last == nil {
		t.Fatal(before)
	}
	if e := set("alice", "verify", dir, true); e != nil {
		t.Fatal(e)
	}
	if e := l.b.SetSubtree(ctx, "alice", "verify", before.Token, "", true); e == nil {
		t.Fatal("stale action")
	}
	narrow := l.status("alice", "verify")
	if !narrow.Limited || narrow.Subtree != dir || narrow.Last != nil || narrow.Interval != 0 || l.status("alice", "index").Limited {
		t.Fatal("unexpected scope", narrow)
	}
	if _, e := l.b.Page(ctx, "alice", "verify", first.Scan, "", "auto", 0); e == nil {
		t.Fatal("old report survived scope change")
	}
	st := l.store.Snapshot()
	g := st.Tool("alice", "verify")
	if g.Source != dir || st.Can(g.Principal(), "/main/user/alice/a", model.Browse) || !st.Can(g.Principal(), dir+"/a.jpg", model.Browse|model.Read) {
		t.Fatal("scope not enforced")
	}
	l.change("alice", "verify", "run", 0)
	if e := set("alice", "verify", "", true); e == nil {
		t.Fatal("changed queued scope")
	}
	l.once("verify")
	if got := l.report("alice", "verify"); got.Count != 1 || got.Items[0].Path != dir+"/a.jpg" || got.Alerts != 0 || got.Items[0].Note != "新基线" {
		t.Fatal("wrong report", got)
	}
	l.change("alice", "verify", "schedule", 10)
	l.change("alice", "verify", "run", 0)
	_ = l.take("verify")
	if s := l.status("alice", "verify"); s.Status != "running" || s.Scanned != 1 || s.Files != 1 {
		t.Fatal("missing progress", s)
	}
	if e := l.store.Update(func(s *model.State) error { s.SystemName = "newserver"; return nil }); e != nil {
		t.Fatal(e)
	}
	j := l.b.active["verify"]
	if !l.b.valid("verify", j) || j.policy.Load() != l.store.Snapshot() {
		t.Fatal("unrelated settings invalidated active scope")
	}
	if e := l.store.Update(func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Path: dir, Subject: "user:alice", Deny: model.Read})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if l.b.valid("verify", j) {
		t.Fatal("revocation ignored")
	}
	l.b.Reconcile()
	st = l.store.Snapshot()
	if g = st.Tool("alice", "verify"); g.Source != "" || st.CheckTool(g) == nil || st.Can(g.Principal(), dir+"/a.jpg", model.Browse) {
		t.Fatal("revoked subtree still accessible")
	}
	if s := l.status("alice", "verify"); !s.Limited || s.Subtree != "" || s.Status != "unavailable" || s.Interval != 0 || s.Last != nil || l.b.Busy() {
		t.Fatal("stale scope", s)
	}
	if e := set("alice", "verify", "", true); e != nil {
		t.Fatal(e)
	}
	if s := l.status("alice", "verify"); s.Limited || s.Status != "idle" || s.Configured {
		t.Fatal("reset", s)
	}
}
