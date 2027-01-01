package web

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func TestFileJobJournalCompletion(t *testing.T) {
	s, _, b := fixture(t, true)
	path := "/local/example.txt"
	b.call(200, "PUT", "/api/files?view=admin&path="+path, "data")
	entry, e := s.files.Stat("tester", path)
	if e != nil {
		t.Fatal(e)
	}
	q := &s.fileQueue
	for range cap(q.slots) {
		q.slots <- struct{}{}
	}
	job := vault.Work{Action: "checksum", Format: "sha512", Items: []vault.FileRef{{Path: path, ETag: entry.ETag}}}
	route := "/api/file-jobs?view=admin"
	id := parse(t, b.call(200, "POST", route, job))["id"].(string)
	b.call(404, "GET", "/api/file-jobs?view=personal&id="+id, nil)
	raw, e := os.ReadFile(q.journal)
	if e != nil || !bytes.Contains(raw, []byte("checksum")) || bytes.Contains(raw, []byte(id)) || bytes.Contains(raw, []byte(entry.ETag)) || bytes.Contains(raw, []byte(path)) {
		t.Fatalf("unexpected active journal %q %v", raw, e)
	}
	for range cap(q.slots) {
		<-q.slots
	}
	q.wg.Wait()
	got := parse(t, b.call(200, "GET", route+"&id="+id, nil))
	if got["state"] != "done" || got["result"] == nil {
		t.Fatal(got)
	}
	raw, e = os.ReadFile(q.journal)
	if e != nil || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("finished job lingered %q %v", raw, e)
	}
	b.call(200, "POST", route, map[string]string{"action": "forget", "id": id})
	b.call(404, "GET", route+"&id="+id, nil)
}

func TestFileJobRestartReportedOnce(t *testing.T) {
	s, _, _ := fixture(t, true)
	m := fileJobMarker{User: "tester", Action: "extract", Started: time.Now().UTC()}
	if e := secure.Save(s.fileQueue.journal, []fileJobMarker{m, {User: "gone", Action: "size", Started: m.Started}}); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		if e := s.openFileJournal(); e != nil {
			t.Fatal(e)
		}
	}
	v := s.recentFiles("tester")
	if len(v) != 1 || v[0].OK || v[0].Action != interruptedFileJob || !strings.Contains(v[0].Target, "解压") || len(s.recentFiles("gone")) != 0 || len(s.fileQueue.rows) != 0 {
		t.Fatal(v)
	}
}

func TestFileJobJournalCorruptionIsLocal(t *testing.T) {
	dir := t.TempDir()
	volumes := filepath.Join(dir, "mnt")
	if e := os.MkdirAll(volumes, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "file-jobs-active.json")
	if e := os.WriteFile(path, []byte("bad"), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := New(Config{Dir: dir, Volumes: volumes, Host: host.NewDemo(volumes)})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if s.fileQueue.checkpoint() == nil {
		t.Fatal("accepted jobs on invalid state")
	}
	if raw, e := os.ReadFile(path); e != nil || string(raw) != "bad" {
		t.Fatal("overwrote damaged file")
	}
}
