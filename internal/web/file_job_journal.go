package web

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// A crash may occur between publishing a file and recording completion. Keep
// only enough information to ask its owner to verify the outcome. There is
// deliberately no session, filename, archive manifest, digest or replay data.
type fileJobMarker struct {
	User    string    `json:"user"`
	Action  string    `json:"action"`
	Started time.Time `json:"started"`
}

const interruptedFileJob = "文件任务中断"

func (m fileJobMarker) title() string {
	switch m.Action {
	case "pack", "extract", "preview", "size", "checksum":
		return activityNames["文件 · "+m.Action]
	}
	return ""
}

func (s *Server) reportInterrupted(m fileJobMarker) {
	if _, ok := s.store.Snapshot().Users[m.User]; !ok {
		return
	}
	s.audit.write(Event{Stopped: true, User: m.User, Source: "local", Action: interruptedFileJob,
		Target: m.title() + " · " + m.Started.UTC().Format(time.RFC3339) + " 开始，服务重启，请先核对结果",
		Detail: "服务中断，任务不会自动重试。输出可能已经发布，请核对后再操作。"})
}

func (s *Server) openFileJournal() error {
	q := &s.fileQueue
	q.journal = filepath.Join(s.dir, "file-jobs-active.json")
	var batch []fileJobMarker
	if err := secure.LoadBounded(q.journal, &batch, 8192); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if batch == nil || len(batch) > maxFileJobs {
		return os.ErrInvalid
	}
	for _, m := range batch {
		if !model.Name(m.User) || m.title() == "" || m.Started.IsZero() {
			return os.ErrInvalid
		}
	}
	if len(batch) == 0 {
		return nil
	}
	for _, m := range batch {
		s.reportInterrupted(m)
	}
	return secure.Save(q.journal, []fileJobMarker{})
}

// Caller holds q.mu. New jobs are not dispatched until the durable marker
// succeeds. A failed completion sync produces a conservative warning.
func (q *fileQueue) checkpoint() error {
	if q.journal == "" {
		return errors.New("文件任务记录不可用，请检查系统日志")
	}
	batch := make([]fileJobMarker, 0, maxFileJobs)
	for _, j := range q.rows {
		if j.cancel != nil {
			batch = append(batch, j.marker())
		}
	}
	return secure.Save(q.journal, batch)
}
func (j *fileJob) marker() fileJobMarker { return fileJobMarker{j.user, j.view.Action, j.view.Started} }
