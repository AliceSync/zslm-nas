package plugin

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// The full reference stays private. An exported report may only contain
// expected hashes for authorized paths that changed or disappeared.
// Keep it together with the last result so accepting a scan is one rename.
type baseline struct {
	At    time.Time            `json:"at"`
	Files map[string]reference `json:"files"`
}
type reference struct {
	Hash     string    `json:"sha256"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}
type savedReport struct {
	Report
	Base *baseline `json:"baseline,omitempty"`
}

func (b *Broker) anchor(g model.ToolScope) string {
	return filepath.Join(b.dir, g.User+"."+g.ID+".initialized")
}

var errReference = errors.New("完整性基线丢失或损坏，请恢复备份。核对可信文件后可清除个人基线并重新扫描")

func newBaseline(r Report, root string) (*baseline, error) {
	ref := &baseline{At: r.Time, Files: make(map[string]reference, r.Count)}
	for _, v := range r.Items {
		if v.Note == "已缺失" {
			continue
		}
		if _, dup := ref.Files[v.Path]; dup {
			return nil, errReference
		}
		ref.Files[v.Path] = reference{v.Hash, v.Size, v.Modified}
	}
	if len(ref.Files) != r.Count || !ref.valid(root) {
		return nil, errReference
	}
	return ref, nil
}
func (r *baseline) valid(root string) bool {
	if r == nil || r.Files == nil || len(r.Files) > MaxEntries || r.At.IsZero() {
		return false
	}
	roots := map[string]bool{}
	for _, dir := range strings.Split(root, "\n") {
		roots[dir] = true
	}
	inside := func(p string) bool {
		for dir := path.Dir(p); dir != "/" && dir != "."; dir = path.Dir(dir) {
			if roots[dir] {
				return true
			}
		}
		return false
	}
	for p, v := range r.Files {
		if !model.Clean(p) || !inside(p) || !secure.Hex(v.Hash, 32) || v.Size < 0 || v.Modified.IsZero() {
			return false
		}
	}
	return true
}

// A missing report with an existing reference marker must never silently
// turn into a trusted first scan. Rotating the generation on a pool change
// separates the new home from every report for the previous one.
func (b *Broker) readSaved(g model.ToolScope) (savedReport, error) {
	var stored savedReport
	var empty savedReport
	if b.fs.ManagedPools() && g.Storage == (model.ToolStorage{}) {
		return empty, nil
	}
	reportFile, done, err := b.reportPath(g)
	if err != nil {
		return empty, err
	}
	defer done()
	err = secure.LoadBounded(reportFile, &stored, 96<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return empty, errors.New("个人扫描报告不可读，请恢复备份或清除报告")
	}
	anchored := false
	if g.ID == "verify" {
		mark, e := os.ReadFile(b.anchor(g))
		if e != nil && !errors.Is(e, os.ErrNotExist) || e == nil && !secure.Hex(string(mark), 16) {
			return empty, errReference
		}
		anchored = string(mark) == g.Generation
	}
	if err != nil || stored.Generation != g.Generation {
		if anchored {
			return empty, errReference
		}
		return empty, nil
	}
	if stored.ID != g.ID || !secure.Hex(stored.Scan, 16) || stored.Count < 0 || stored.Count > MaxEntries || len(stored.Items) > 2*MaxEntries || stored.Time.IsZero() {
		return empty, errors.New("扫描报告无效")
	}
	if g.ID == "verify" {
		if !anchored || !stored.Base.valid(g.Source) {
			return empty, errReference
		}
		if _, err := newBaseline(stored.Report, g.Source); err != nil {
			return empty, err
		}
	}
	return stored, nil
}
func (b *Broker) compare(ctx context.Context, j *run, original *baseline, report *Report) (*baseline, error) {

	for _, root := range j.grant.Roots() {
		if _, e := b.fs.Stat(j.grant.Principal(), root); e != nil {
			return nil, e
		}
	}
	if original == nil {
		report.ComparedTo = &report.Time
		for i := range report.Items {
			report.Items[i].Note = "新基线"
		}
		return newBaseline(*report, j.grant.Source)
	}
	report.ComparedTo = &original.At
	seen := make(map[string]bool, len(report.Items))
	for i := range report.Items {
		file := &report.Items[i]
		seen[file.Path] = true
		prev, known := original.Files[file.Path]
		switch {
		case !known:
			file.Note = "已新增"
			report.Alerts++
		case prev.Hash != file.Hash:
			file.Note = "已变化"
			file.Expected = prev.Hash
			report.Alerts++
		default:
			file.Note = "一致"
		}
	}
	var absent []string
	for p := range original.Files {
		if !seen[p] && j.policy.Load().Can(j.grant.Principal(), p, model.Browse|model.Read) {
			absent = append(absent, p)
		}
	}
	slices.Sort(absent)
	for _, p := range absent {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		// Do not misreport I/O errors, unsafe entries or newly hidden paths as
		// deletions, and never disclose paths now excluded by access rules.
		st, e := b.fs.Stat(j.grant.Principal(), p)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
		if e == nil && !st.Dir {
			return nil, errors.New("目录已变化，请重新扫描")
		}
		old := original.Files[p]
		report.Items = append(report.Items, Item{Path: p, Expected: old.Hash, Size: old.Size, Modified: old.Modified, Note: "已缺失"})
		report.Alerts++
		report.Missing++
	}
	return original, nil
}

func (b *Broker) Accept(user, scan string) error {
	b.configure.Lock()
	defer b.configure.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.store.Snapshot()
	g := s.Tool(user, "verify")
	if !model.Name(user) || g.Generation == "" || s.CheckTool(g) != nil {
		return os.ErrPermission
	}
	st := b.slot(g)
	if !validReport(g, st.last) || st.blocked || b.active["verify"] != nil && b.active["verify"].grant.User == user || !st.due.IsZero() || st.last.Scan != scan || scan == "" || st.last.Accepted || st.last.Alerts == 0 {
		return errors.New("报告不可用、已更新或正在扫描，请刷新并核对")
	}
	saved, err := b.readSaved(g)
	if err != nil {
		return err
	}
	last := saved.Report
	if !validReport(g, &last) || last.Scan != scan || last.Accepted {
		return errReference
	}
	for _, v := range last.Items {
		if !s.Can(g.Principal(), v.Path, model.Browse|model.Read) {
			return os.ErrPermission
		}
	}
	ref, err := newBaseline(last, g.Source)
	if err != nil {
		return err
	}
	if b.store.Snapshot().Tool(user, g.ID) != g {
		return os.ErrPermission
	}
	last.Accepted = true
	reportFile, done, err := b.reportPath(g)
	if err != nil {
		return err
	}
	defer done()
	if err := secure.Save(reportFile, savedReport{last, ref}); err != nil {
		return errors.New("更新基线失败")
	}
	st.last = summary(last)
	st.event = secure.Random(12)
	return nil
}
