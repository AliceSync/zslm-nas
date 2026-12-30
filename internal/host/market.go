//go:build nasprototype

package host

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/market"
)

// LabCatalog is available only to tests using a Demo host. There is no
// command or upload endpoint for this code on the privileged host agent.
func (d *Demo) LabCatalog() *market.Manager {
	return market.New(filepath.Join(d.base, ".zslmnas-apps"), true).WithVolumes(func(name string) (*os.File, error) {
		if !volumeName.MatchString(name) || name == "local" {
			return nil, local.ErrVolume
		}
		root, err := os.OpenFile(filepath.Join(d.base, name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, local.ErrVolume
		}
		return root, nil
	})
}
