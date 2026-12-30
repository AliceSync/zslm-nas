package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// Called with the namespace locked. No account or new home mapping becomes
// visible until every directory is safe and durable. Never adopt pre-existing
// files as personal data, even if a disk was just imported.
func (fs *FS) homePolicy(update func(*model.State) error) error {
	var root *os.File
	var created []string
	defer func() {
		if root != nil {
			root.Close()
		}
	}()
	err := fs.store.Update(func(d *model.State) error {
		prev := fs.store.Snapshot()
		if e := update(d); e != nil {
			return e
		}
		if d.HomePool == "" {
			return nil
		}
		if e := d.Validate(); e != nil {
			return e
		}
		change := d.HomePool != prev.HomePool
		var list []string
		for name := range d.Users {
			if _, ok := prev.Users[name]; !ok || change {
				list = append(list, name)
			}
		}
		if len(list) == 0 {
			return nil
		}
		slices.Sort(list)
		pool := "/" + d.HomePool
		var e error
		root, e = fs.open(pool, true)
		if e != nil {
			return fmt.Errorf("默认存储池 %s 不可用，请检查挂载状态", d.HomePool)
		}
		for _, name := range list {
			dest := d.Home(name)
			if prev.Pinned(dest) {
				return fmt.Errorf("个人目录 %s 已有关联授权，请先解除关联", dest)
			}
			if e = makeDir(root, name); e != nil {
				// Switching back is safe only for an empty, unlinked, unclaimed
				// directory on this exact mount. New accounts must get fresh paths.
				_, known := prev.Users[name]
				if !errors.Is(e, os.ErrExist) {
					return e
				}
				if !known || !emptyHome(root, name) {
					return fmt.Errorf("个人目录 %s 已存在，请先以管理员身份整理同名文件或目录", dest)
				}
				continue
			}
			created = append(created, name)
			fs.invalidate(dest)
		}
		return nil
	})
	if err != nil {
		for _, name := range created {
			_ = remove(root, name, true)
		}
	} else {
		current := fs.store.Snapshot()
		for home, q := range fs.quotas {
			if root, limit := current.Capacity(home); root != home || limit != q.limit {
				delete(fs.quotas, home)
			}
		}
	}
	return err
}

func emptyHome(root *os.File, name string) bool {
	f, e := directory(root, name)
	if e != nil {
		return false
	}
	defer f.Close()
	_, e = f.Readdirnames(1)
	return e == io.EOF
}
