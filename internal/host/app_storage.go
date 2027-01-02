package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

// A placement is a policy for NEW allocations. On-disk records point at
// immutable registrations so no change of policy relocates existing data.
type placement struct {
	Default   shop.Location            `json:"default"`
	Overrides map[string]shop.Location `json:"overrides,omitempty"`
}

const (
	scopeDocker = "docker"
	scopeVM     = "vm"
	scopeTask   = "addon:autotask"
	scopeTools  = "tools"
)

type AppTarget struct {
	Pool      string `json:"pool"`
	Available bool   `json:"available"`
}
type AppStorage struct {
	Overrides map[string]AppTarget `json:"overrides,omitempty"`
	Pool      string               `json:"pool"`
	Token     string               `json:"token,omitempty"`
	Available bool                 `json:"available"`
	Warning   string               `json:"warning,omitempty"`
	Bindings  []AppBinding         `json:"bindings,omitempty"`
}
type AppBinding struct {
	Directory string `json:"directory"` // Relative to the pool mount, never a client-supplied path.
	ID        string `json:"id"`
	Pool      string `json:"pool"`
	Available bool   `json:"available"`
}

var errAppLocation = errors.New("应用数据池未挂载、受保护或身份不符，请检查存储管理中的应用数据设置")
var errAppSettings = errors.New("应用数据位置记录异常，已停止分配，请先检查系统日志和备份")

const appSettingFile = "app-placement.json"

func appPool(v Volume) bool {
	return v.Mounted && v.Stage == "ready" && v.Protection == "" && v.IdentityIssue == "" && v.Name != "local" && volumeName.MatchString(v.Name)
}
func locationReady(l shop.Location, vs []Volume) bool {
	return l.Pool != "" && slices.ContainsFunc(vs, func(v Volume) bool {
		return v.Name == l.Pool && appPool(v) && v.RegistrationID() == l.Registration
	})
}

func appScope(s string) bool {
	return s == scopeVM || s == scopeTools || s == scopeDocker || s == scopeTask ||
		strings.HasPrefix(s, "app:") && app.ID(strings.TrimPrefix(s, "app:"))
}
func (p placement) valid() bool {
	if p.Default != (shop.Location{}) && !p.Default.Valid() || len(p.Overrides) > 256 {
		return false
	}
	for key, l := range p.Overrides {
		if !appScope(key) || l.Pool == "" || !l.Valid() {
			return false
		}
	}
	return true
}
func (p placement) target(key string) shop.Location {
	if v, ok := p.Overrides[key]; ok {
		return v
	}
	return p.Default
}

func (m *Machine) storedLocation() (placement, error) {
	var p placement
	e := secure.Load(filepath.Join(m.db, appSettingFile), &p)
	if errors.Is(e, os.ErrNotExist) {
		return placement{}, nil
	}
	if e != nil || !p.valid() {
		return placement{}, errAppSettings
	}
	return p, nil
}

var errNoAppPool = errors.New("请先在「存储管理 → 应用数据」指定全局或专属存储池")

func (m *Machine) appLocation(key string) (shop.Location, error) {
	if !appScope(key) {
		return shop.Location{}, errAppSettings
	}
	p, err := m.storedLocation()
	if err != nil {
		return shop.Location{}, err
	}
	l := p.target(key)
	if l.Pool == "" {
		return shop.Location{}, errNoAppPool
	}
	if _, err = m.appRoot(l); err != nil {
		return shop.Location{}, err
	}
	return l, nil
}
func (m *Machine) DefaultLocation(id string) (shop.Location, error) {
	return m.appLocation("app:" + id)
}
func appChoice(p placement, vs []Volume) AppStorage {
	choices := []string{}
	for _, v := range vs {
		if appPool(v) {
			choices = append(choices, v.RegistrationID())
		}
	}
	slices.Sort(choices)
	policy, _ := json.Marshal(p)
	token := secure.Digest("apps-v2\x00" + string(policy) + "\x00" + strings.Join(choices, "\x00"))
	s := AppStorage{Pool: p.Default.Pool, Token: token, Available: locationReady(p.Default, vs), Overrides: make(map[string]AppTarget)}
	for k, l := range p.Overrides {
		s.Overrides[k] = AppTarget{Pool: l.Pool, Available: locationReady(l, vs)}
	}
	if s.Pool != "" && !s.Available {
		s.Warning = errAppLocation.Error()
	}
	return s
}

func chooseLocation(p placement, vs []Volume, r Request) (placement, error) {
	if !p.valid() || r.Action != "" && !appScope(r.Action) {
		return p, errAppSettings
	}
	if appChoice(p, vs).Token != r.Token {
		return p, errors.New("存储池或应用位置有变动，请刷新后重试")
	}
	var next shop.Location
	if r.Name != "" {
		for _, v := range vs {
			if v.Name == r.Name && appPool(v) {
				next = shop.Location{Pool: v.Name, Registration: v.RegistrationID()}
				break
			}
		}
		if next.Pool == "" {
			return p, errAppLocation
		}
	}
	if r.Action == "" {
		p.Default = next
	} else {
		p.Overrides = maps.Clone(p.Overrides)
		if r.Name == "" {
			delete(p.Overrides, r.Action)
		} else {
			if p.Overrides == nil {
				p.Overrides = make(map[string]shop.Location)
			}
			p.Overrides[r.Action] = next
		}
	}
	if !p.valid() {
		return placement{}, errAppSettings
	}
	return p, nil
}
func (m *Machine) setAppStorage(r Request) error {
	p, e := m.storedLocation()
	if e != nil {
		return e
	}
	vs, e := m.records()
	if e != nil {
		return e
	}
	next, e := chooseLocation(p, vs, r)
	if e != nil {
		return e
	}
	if r.Name != "" {
		if _, e = m.appRoot(next.target(r.Action)); e != nil {
			return e
		}
	}
	return secure.Save(filepath.Join(m.db, appSettingFile), next)
}

func (m *Machine) appStorage(vs []Volume) *AppStorage {
	loc, err := m.storedLocation()
	if err != nil {
		return &AppStorage{Warning: err.Error()}
	}
	a := appChoice(loc, vs)
	for k, t := range a.Overrides {
		if t.Available {
			if _, e := m.appRoot(loc.Overrides[k]); e != nil {
				t.Available = false
				a.Overrides[k] = t
			}
		}
	}
	if a.Available {
		if _, err = m.appRoot(loc.Default); err != nil {
			a.Available = false
			a.Warning = err.Error()
		}
	}
	m.taskBinding(&a, vs, m.taskDir(), "AutoTask")
	if libs, e := m.libraries(); e != nil {
		a.Warning = e.Error()
	} else {
		for _, l := range libs.Libraries {
			id := "Docker · 已停用"
			if libs.Active == l.Key {
				id = "Docker · 当前库"
			} else if libs.Removing == l.Key {
				id = "Docker · 等待清理"
			}
			a.Bindings = append(a.Bindings, AppBinding{ID: id, Pool: l.Pool, Directory: "system/docker", Available: locationReady(l.Location, vs)})
		}
	}
	if m.shop != nil {
		locations, err := m.shop.Locations()
		if err != nil {
			a.Warning = "无法核对已安装应用的数据位置"
			a.Token = ""
			return &a
		}
		for id, l := range locations {
			a.Bindings = append(a.Bindings, AppBinding{ID: id, Pool: l.Pool, Directory: "system/apps/" + id, Available: locationReady(l, vs)})
		}
		slices.SortFunc(a.Bindings, func(i, j AppBinding) int { return strings.Compare(i.ID, j.ID) })
	}
	return &a
}

func (m *Machine) taskBinding(a *AppStorage, vs []Volume, dir, label string) {
	_, d, err := m.taskImage(dir)
	if d.Pool != "" {
		a.Bindings = append(a.Bindings, AppBinding{ID: label, Pool: d.Pool, Directory: "system/addons/autotask", Available: err == nil && locationReady(d.Location, vs)})
	} else if err != nil {
		a.Warning = label + " 登记异常，请在附加组件中检查"
	}
}

// Detailed disk and volume locations are read only for the explicit
// administrator view. No Docker socket or libvirt request is needed.
func (a *AppStorage) addVM(v VM, volumes []Volume, demo bool) {
	for _, d := range v.Disks {
		slot := fmt.Sprintf("虚拟机 %s · 硬盘 %d", v.Name, d.Slot)
		if d.Slot == 1 {
			slot += " 与安装介质"
		} else if d.Detached {
			slot += "（已断开）"
		}
		ok := slices.ContainsFunc(volumes, func(p Volume) bool {
			return p.Name == d.Pool && appPool(p) && (demo || d.Registration == p.RegistrationID() && p.FSID == d.FSID)
		})
		a.Bindings = append(a.Bindings, AppBinding{ID: slot, Pool: d.Pool, Directory: filepath.Join("system", "vm", v.UUID), Available: ok})
	}
}

func (m *Machine) inspectBindings(ctx context.Context, a *AppStorage, vs []Volume) {
	if a == nil {
		return
	}
	m.taskBinding(a, vs, m.restorePoint(), "AutoTask · 还原点")
	files, e := filepath.Glob(m.vmRecord("*"))
	if e != nil {
		a.Warning = "虚拟机目录暂时无法核对"
	}
	for _, file := range files {
		if ctx.Err() != nil || len(a.Bindings) > 8192 {
			a.Warning = "部分记录未加载，请打开虚拟机或 Docker 核对"
			return
		}
		var v VM
		if secure.LoadBounded(file, &v, 128<<10) != nil || validVM(v) != nil || m.vmRecord(v.Name) != file {
			a.Warning = "有虚拟机记录异常，请查看虚拟机和系统日志"
			continue
		}
		a.addVM(v, vs, false)
	}
	libs, e := m.libraries()
	if e != nil {
		a.Warning = e.Error()
		return
	}
	for _, lib := range libs.Libraries {
		if ctx.Err() != nil {
			a.Warning = "读取库登记超时，请重新打开"
			return
		}
		list, err := (docker.Host{DB: m.db, Library: lib.Key}).VolumeLocations()
		if err != nil {
			a.Warning = "有 Docker 专属卷登记无法核对，请查看系统日志"
			continue
		}
		for _, v := range list {
			if len(a.Bindings) >= 8192 {
				a.Warning = "仅显示前 8192 项，请按运行库查看其余专属卷"
				return
			}
			a.Bindings = append(a.Bindings, AppBinding{
				ID:        "Docker · " + lib.Pool + " 库 · 卷 " + v.Name,
				Directory: "system/docker-volumes",
				Pool:      v.Pool, Available: locationReady(shop.Location{Pool: v.Pool, Registration: v.Registration}, vs),
			})
		}
	}
	slices.SortStableFunc(a.Bindings, func(i, j AppBinding) int { return strings.Compare(i.ID, j.ID) })
}

func (m *Machine) appStorageDependency(ctx context.Context, pool string, retire bool) error {
	if pool == "" || m.db == "" {
		return nil
	}
	if retire {
		loc, e := m.storedLocation()
		if e != nil {
			return e
		}
		if loc.Default.Pool == pool {
			return errors.New("请先在「应用数据」更换或清除全局存储池")
		}
		for key, l := range loc.Overrides {
			if l.Pool == pool {
				return fmt.Errorf("请先在「应用数据」更换或清除 %s 的专属池", key)
			}
		}
	}
	for _, dir := range []string{m.taskDir(), m.restorePoint()} {
		d, e := readTaskDisk(dir)
		if e != nil {
			return e
		}
		if d.Pool != pool {
			continue
		}
		if retire {
			return errors.New("AutoTask 的专用数据盘或还原点仍在此存储池，请先备份并清理保留数据")
		}
		// The offline record and revoked registry prevent subsequent
		// activation. Confirm systemd has stopped and the agent no longer
		// publishes a path for the data image before detaching it.
		if dir == m.taskDir() {
			st, err := m.taskStatus(ctx)
			_, linkErr := os.Lstat(m.taskRuntimeImage())
			if err != nil || !st.Inactive || !os.IsNotExist(linkErr) {
				return errors.New("请先在附加组件中停止 AutoTask，确认专用数据盘已释放")
			}
		}
	}
	if m.shop != nil {
		id, e := m.shop.PoolUser(pool, retire)
		if e != nil {
			return errAppSettings
		}
		if id != "" {
			if retire {
				return fmt.Errorf("应用 %s 在此池上有私有配置，须先备份并移除关联", id)
			}
			return fmt.Errorf("请先在应用商店停止使用此池的应用 %s", id)
		}
	}
	return nil
}

func (m *Machine) appRoot(loc shop.Location) (string, error) {
	if !loc.Valid() || loc.Pool == "" {
		return "", errAppLocation
	}
	var v Volume
	if secure.Load(m.recordFile(loc.Pool), &v) != nil || v.Name != loc.Pool || v.FSID == "" || v.Stage != "ready" || v.RegistrationID() != loc.Registration || m.protected(loc.Pool) != "" {
		return "", errAppLocation
	}
	if _, problem := m.identityIssues.Load(loc.Pool); problem {
		return "", errAppLocation
	}
	point := filepath.Join(m.volumes, loc.Pool)
	num, ok := mountInfo(point)
	data, err := os.Lstat(filepath.Join(point, "data"))
	if !ok || num == "" || err != nil || !m.registry.Match(loc.Pool, data, m.uid, m.gid, loc.Registration) {
		return "", errAppLocation
	}
	st, e := os.Lstat(point)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Dev != data.Sys().(*syscall.Stat_t).Dev {
		return "", errAppLocation
	}
	return point, nil
}

// Private state is a sibling of the file server's data tree. Even an
// administrator's file manager cannot substitute a directory or link here.
func systemDir(point string, create bool, children ...string) (string, error) {
	base, err := local.SystemDir(point, create)
	if err != nil {
		return "", errAppLocation
	}
	return privatePoolDir(base, create, children...)
}
func privatePoolDir(root string, create bool, children ...string) (string, error) {
	parent, e := os.Lstat(root)
	if e != nil || !parent.IsDir() || parent.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || parent.Mode().Perm()&0022 != 0 {
		return "", errAppLocation
	}
	for _, part := range children {
		if part == "" || part == "." || part == ".." || part != filepath.Base(part) || strings.Contains(part, "/") {
			return "", errAppLocation
		}
		root = filepath.Join(root, part)
		if create {
			if e = os.Mkdir(root, 0700); e != nil && !os.IsExist(e) {
				return "", e
			}
		}
		st, e := os.Lstat(root)
		if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Dev != parent.Sys().(*syscall.Stat_t).Dev {
			return "", errAppLocation
		}
	}
	return root, nil
}
func (m *Machine) ConfigBase(loc shop.Location, id string, create bool) (string, error) {
	if !app.ID(id) {
		return "", errAppLocation
	}
	point, e := m.appRoot(loc)
	if e != nil {
		return "", e
	}
	return systemDir(point, create, "apps", id)
}
