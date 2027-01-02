// Package plugin implements three first-party services. In production each
// worker is a different OS user in an empty root with a single broker socket.
package plugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const Socket = "/run/zslm-nas-plugins/broker.sock"
const MaxEntries = 50000

// Three sets of paths can coexist in one persisted integrity report
// (current, missing and baseline). Leave room for the other fields.
const maxPathJSON = 12 << 20
const maxBytes int64 = 64 << 30

var IDs = []string{"index", "dedup", "verify"}

type workItem struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}
type order struct {
	Token string     `json:"token"`
	Files []workItem `json:"files"`
}
type output struct {
	Hashes []string `json:"hashes"`
	Notes  []string `json:"notes"`
	Failed bool     `json:"failed"`
}

type worker struct {
	id string
	c  *http.Client
}

func (w worker) send(ctx context.Context, op, token string, body io.Reader) (*http.Response, error) {
	req, e := http.NewRequestWithContext(ctx, "POST", "http://broker/"+op, body)
	if e != nil {
		return nil, e
	}
	req.Header.Set("X-Plugin", w.id)
	req.Header.Set("X-Job", token)
	resp, e := w.c.Do(req)
	if e != nil {
		return nil, e
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		resp.Body.Close()
		return nil, fmt.Errorf("broker %d", resp.StatusCode)
	}
	return resp, nil
}

func (w worker) hash(ctx context.Context, job order, i int) (string, error) {
	resp, e := w.send(ctx, "read?index="+strconv.Itoa(i), job.Token, nil)
	if e != nil {
		return "", e
	}
	defer resp.Body.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(resp.Body, job.Files[i].Size+1))
	if e != nil || n != job.Files[i].Size {
		return "", errors.New("incomplete input")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Orders contain no host paths or credentials. Workers can request only a
// numbered input for their own one-time job. The indexer gets no reads at all.
func (w worker) once(ctx context.Context) error {
	r, e := w.send(ctx, "job", "", nil)
	if e != nil {
		return e
	}
	defer r.Body.Close()
	if r.StatusCode == 204 {
		return nil
	}
	var job order
	if e = secure.Decode(io.LimitReader(r.Body, 64<<20), &job); e != nil {
		return e
	}
	if len(job.Files) > MaxEntries {
		return errors.New("job exceeds limit")
	}
	out := output{Hashes: make([]string, len(job.Files)), Notes: make([]string, len(job.Files))}
	seen := map[string]bool{}
	for i, item := range job.Files {
		switch w.id {
		case "index":
			out.Notes[i] = "已索引"
		case "dedup", "verify":
			if w.id == "dedup" && item.Size == 0 {
				out.Notes[i] = "空文件"
				continue
			}
			sum, err := w.hash(ctx, job, i)
			if err != nil {
				out.Failed = true
				break
			}
			out.Hashes[i] = sum
			if w.id == "dedup" {
				if seen[sum] {
					out.Notes[i] = "重复"
				} else {
					out.Notes[i] = "首份"
					seen[sum] = true
				}
			} else {
				out.Notes[i] = "已计算"
			}
		}
		if out.Failed {
			break
		}
	}
	b, e := json.Marshal(out)
	if e != nil {
		return e
	}
	resp, e := w.send(ctx, "finish", job.Token, bytes.NewReader(b))
	if e != nil {
		return e
	}
	resp.Body.Close()
	return nil
}

// Run does not start a shell or load third-party code.
func Run(ctx context.Context, id, socket string) error {
	if !model.Plugin(id) {
		return errors.New("unknown plugin")
	}
	w := worker{id, local.Client(socket)}
	defer w.c.CloseIdleConnections()
	for {
		if err := w.once(ctx); err != nil && ctx.Err() == nil {
			log.Print("plugin ", id, ": ", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(4 * time.Second):
		}
	}
}
