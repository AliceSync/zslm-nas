package plugin

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const ReportPageSize = 50

type ReportPage struct {
	Report
	Offset  int  `json:"offset"`
	Matches int  `json:"matches"`
	Flagged bool `json:"flagged"`
}

// Only a single report can occupy the reader cache, independent of the
// number of accounts. Loading and checking its ACL never holds the broker
// scheduler lock. No file or policy changes are permitted between pages.
type reportReader struct {
	mu     sync.Mutex
	recent *viewedReport
	timer  *time.Timer
	epoch  uint64
}
type viewedReport struct {
	user         string
	policy       *model.State
	file, anchor os.FileInfo
	data         Report
}

func (r *reportReader) keep(v *viewedReport) {
	if r.timer != nil {
		r.timer.Stop()
	}
	r.recent = v
	r.epoch++
	current := r.epoch
	r.timer = time.AfterFunc(90*time.Second, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if current == r.epoch {
			r.recent = nil
			r.timer = nil
		}
	})
}

func sameReportFile(old, current os.FileInfo) bool {
	return old != nil && current != nil && old.Mode().IsRegular() && current.Mode().IsRegular() &&
		os.SameFile(old, current) && old.Size() == current.Size() && old.ModTime().Equal(current.ModTime())
}
func (b *Broker) viewReport(ctx context.Context, user, id string) (*viewedReport, error) {
	if !model.Plugin(id) || !model.Name(user) {
		return nil, os.ErrNotExist
	}
	s := b.store.Snapshot()
	key := s.Tool(user, id)
	path, done, e := b.reportPath(key)
	if e != nil {
		return nil, e
	}
	defer done()
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() {
		return nil, os.ErrNotExist
	}
	var anchor os.FileInfo
	if id == "verify" {
		anchor, e = os.Lstat(b.anchor(key))
		if e != nil || !anchor.Mode().IsRegular() {
			return nil, errReference
		}
	}
	if v := b.reader.recent; v != nil && v.policy == s && v.user == user && v.data.ID == id && sameReportFile(v.file, info) && (id != "verify" || sameReportFile(v.anchor, anchor)) {
		return v, nil
	}
	b.reader.recent = nil
	rep, err := b.readReport(ctx, s, user, id)
	if err != nil {
		return nil, err
	}
	return &viewedReport{user: user, policy: s, file: info, anchor: anchor, data: rep}, nil
}

func (b *Broker) Page(ctx context.Context, user, id, scan, query, flag string, offset int) (ReportPage, error) {
	var page ReportPage
	if offset < 0 || offset > 2*MaxEntries || offset%ReportPageSize != 0 || len(query) > 2048 || !utf8.ValidString(query) ||
		(scan != "" && !secure.Hex(scan, 16)) || (offset > 0 && scan == "") || (flag != "auto" && flag != "1" && flag != "0") {
		return page, os.ErrInvalid
	}
	r := &b.reader
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	v, e := b.viewReport(ctx, user, id)
	if e != nil {
		return page, e
	}
	if scan != "" && scan != v.data.Scan {
		return page, errors.New("扫描报告已更新，请重新打开")
	}
	page.Report = *summary(v.data)
	page.Flagged = flag == "1" || flag == "auto" && v.data.Alerts > 0
	page.Offset = offset
	q := strings.ToLower(strings.TrimSpace(query))
	for i, item := range v.data.Items {
		if i%256 == 0 && ctx.Err() != nil {
			return ReportPage{}, ctx.Err()
		}
		if page.Flagged && item.Note != "重复" && item.Note != "已新增" && item.Note != "已缺失" && item.Note != "已变化" {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(item.Path), q) && !strings.Contains(item.Hash, q) && !strings.Contains(item.Expected, q) && !strings.Contains(item.Note, q) {
			continue
		}
		if page.Matches >= offset && len(page.Items) < ReportPageSize {
			page.Items = append(page.Items, item)
		}
		page.Matches++
	}
	if !b.stillCurrent(v) {
		return ReportPage{}, errors.New("报告或目录权限已更新，请重新打开")
	}
	r.keep(v)
	return page, nil
}
func (b *Broker) stillCurrent(v *viewedReport) bool {
	key := v.policy.Tool(v.user, v.data.ID)
	path, done, e := b.reportPath(key)
	if e != nil {
		return false
	}
	defer done()
	info, _ := os.Lstat(path)
	if !sameReportFile(v.file, info) {
		return false
	}
	if key.ID == "verify" {
		mark, _ := os.Lstat(b.anchor(key))
		if !sameReportFile(v.anchor, mark) {
			return false
		}
	}
	return b.store.Snapshot() == v.policy
}
