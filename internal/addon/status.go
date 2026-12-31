package addon

import (
	"context"
	"io"
)

type Status struct {
	StorageError bool   `json:"storageError,omitempty"`
	Installed    bool   `json:"installed"`
	Version      string `json:"version,omitempty"`
	Running      bool   `json:"running"`
	Enabled      bool   `json:"enabled"`
	Data         bool   `json:"data"`
	Warning      string `json:"warning,omitempty"`
	Token        string `json:"token"`
}

// Install is separate from the generic command surface. No file names,
// file descriptors or dependency selection come from the unprivileged API.
type Installer interface {
	InstallAutoTask(context.Context, string, string, io.Reader) (Status, error)
}
