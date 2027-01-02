package addon

import (
	"context"
	"encoding/json"
	"io"
	"time"
)

type Status struct {
	Pool         string `json:"pool,omitempty"`
	StorageError bool   `json:"storageError,omitempty"`
	Installed    bool   `json:"installed"`
	Version      string `json:"version,omitempty"`
	Running      bool   `json:"running"`
	Enabled      bool   `json:"enabled"`
	Data         bool   `json:"data"`
	Warning      string `json:"warning,omitempty"`
	Checkpoint   string `json:"checkpoint,omitempty"`
	Allocated    int64  `json:"allocated,omitempty"`
	Inactive     bool   `json:"inactive"`
	Token        string `json:"token"`
}

// Install is separate from the generic command surface. No file names,
// file descriptors or dependency selection come from the unprivileged API.
type Installer interface {
	InstallAutoTask(context.Context, string, string, io.Reader) (Status, error)
}

type Usage struct {
	Used  uint64 `json:"used"`
	Total uint64 `json:"total"`
}

func VolumeUsage(parent context.Context) (*Usage, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	raw, e := peer(ctx, "usage", nil, 256)
	if e != nil {
		return nil, e
	}
	var u Usage
	if json.Unmarshal(raw, &u) != nil || u.Total > uint64(Quota) || u.Total == 0 || u.Used > u.Total {
		return nil, ErrUnavailable
	}
	return &u, nil
}
