package plugin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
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

func (b *Broker) anchor() string { return filepath.Join(b.dir, "verify.initialized") }

var errReference = errors.New("完整性基线丢失或损坏，请恢复备份。确认当前文件可信后也可重新配置授权建立新基线")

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
	for p, v := range r.Files {
		if !model.Clean(p) || p == root || !model.Under(root, p) || !secure.Hex(v.Hash, 32) || v.Size < 0 || v.Modified.IsZero() {
			return false
		}
	}
	return true
}

// An established baseline cannot silently become a fresh scan if the
// private report alone disappears. Reconfiguration rotates the generation.
func (b *Broker) loadBase(g model.Grant, stored *savedReport, loadErr error) (*baseline, error) {
	mark, e := os.ReadFile(b.anchor())
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, errReference
	}
	if e == nil && !secure.Hex(string(mark), 16) {
		return nil, errReference
	}
	anchored := len(mark) > 0 && string(mark) == g.Generation
	if loadErr != nil || stored.Generation != g.Generation {
		if anchored || loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
			return nil, errReference
		}
		return nil, nil
	}
	if stored.ID != "verify" || !stored.Base.valid(g.Source) || !secure.Hex(stored.Scan, 16) || stored.Count < 0 || stored.Count > MaxEntries || len(stored.Items) > 2*MaxEntries {
		return nil, errReference
	}
	if _, e = newBaseline(stored.Report, g.Source); e != nil {
		return nil, e
	}
	if !anchored {
		if e = secure.Replace(b.anchor(), []byte(g.Generation)); e != nil {
			return nil, e
		}
	}
	return stored.Base, nil
}

func (b *Broker) compare(ctx context.Context, j *run, report *Report) (*baseline, error) {
	original := j.base
	if _, e := b.fs.Stat("plugin:verify", j.grant.Source); e != nil {
		return nil, e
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
		if !seen[p] && j.policy.Can("plugin:verify", p, model.Browse|model.Read) {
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
		st, e := b.fs.Stat("plugin:verify", p)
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

// Accept promotes exactly the reviewed scan, never a later result that
// arrived while the administrator was reading the confirmation dialog.
func (b *Broker) Accept(scan string) error {
	b.configure.Lock()
	defer b.configure.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state["verify"]
	snapshot := b.store.Snapshot()
	g := snapshot.Plugins["verify"]
	if !validReport(g, st.last) || snapshot.CheckGrant("verify", g) != nil || st.blocked || st.job != nil || st.due || st.last == nil || st.last.Scan != scan || scan == "" || st.last.Generation != g.Generation || st.last.Accepted || st.last.Alerts == 0 {
		return errors.New("报告不可用、已更新或正在扫描，请刷新并核对")
	}
	last := *st.last
	ref, err := newBaseline(last, g.Source)
	if err != nil {
		return err
	}
	for p := range ref.Files {
		if !b.store.Snapshot().Can("plugin:verify", p, model.Browse|model.Read) {
			return os.ErrPermission
		}
	}
	last.Accepted = true
	if e := secure.Save(b.file("verify"), savedReport{last, ref}); e != nil {
		return e
	}
	st.base = ref
	st.last = &last
	return nil
}
