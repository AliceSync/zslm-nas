package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Derived inventory, never a persisted part of the volume.
type Maintenance struct {
	Action    string `json:"action,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Scan      string `json:"scan,omitempty"`
	CanRepair bool   `json:"canRepair,omitempty"`
}

func scanSummary(raw string) string {
	var fields []string
	for _, s := range strings.Split(raw, "\n") {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "scan:") {
			fields = append(fields, strings.TrimSpace(strings.TrimPrefix(s, "scan:")))
		} else if len(fields) > 0 {
			if s == "" || strings.Contains(s, ":") && strings.HasSuffix(s, ":") || len(fields) == 4 {
				break
			}
			fields = append(fields, s)
		}
	}
	s := strings.Join(fields, " · ")
	if len(s) > 512 {
		return ""
	}
	return s
}

func checkTag(v Volume, disks []Disk) string {
	var b strings.Builder
	b.WriteString(v.UUID + "|" + v.FSID)
	for _, d := range disks {
		b.WriteString("|" + driveTicket(d))
	}
	return secure.Digest(b.String())
}

func (m *Machine) maintenanceFor(v Volume, inv Reply) Maintenance {
	disabled := func(s string) Maintenance { return Maintenance{Reason: s} }
	if v.Level == "0" {
		return disabled("RAID 0 没有冗余，无法检查或修复副本。任意一盘故障都会影响全池。")
	}
	if v.Level == "single" {
		return disabled("单盘没有冗余校验。文件系统检查须卸载后离线进行。")
	}
	if !volumeName.MatchString(v.Name) || v.Name == "local" || v.UUID == "" || !v.Mounted || v.Stage != "ready" || v.IdentityIssue != "" || v.Protection != "" {
		return disabled("请先核验并挂载，等待初始同步完成。")
	}
	if inv.Health == nil || smartRisk(v, *inv.Health) != "" {
		return disabled("存在磁盘故障，请先核实备份与设备健康。")
	}
	members, report := resolveMembers(v.Disks, inv.Disks)
	if len(members) == 0 || slices.ContainsFunc(report, func(s MemberStatus) bool { return s.State != "matched" }) {
		return disabled("成员身份不符。")
	}
	if isZFS(v.Level) {
		st := Maintenance{Action: "scrub"}
		if text, ok := m.scans.Load(v.UUID); ok {
			st.Scan = text.(string)
		}
		if v.PoolState != "ONLINE" || strings.Contains(st.Scan, "in progress") || strings.Contains(st.Scan, "paused") {
			st.Action = ""
			st.Reason = "请等待池恢复在线且空闲。"
		}
		return st
	}
	a, err := findArray(v, inv.Arrays)
	if err != nil || arrayRisk(v, inv.Arrays, inv.Disks) != "" || !a.WritableState() || a.Sync != "idle" || !isMD(v.Level) {
		return disabled("仅对完整、健康且空闲的托管阵列开放。")
	}
	tag, ok := m.checks.Load(v.UUID)
	repair := (v.Level == "5" || v.Level == "6") && a.Mismatch != nil && *a.Mismatch > 0 && ok && tag == checkTag(v, members)
	return Maintenance{Action: "check", CanRepair: repair}
}
func (m *Machine) maintenanceList(inv Reply) map[string]Maintenance {
	out := map[string]Maintenance{}
	for _, v := range inv.Volumes {
		out[v.Name] = m.maintenanceFor(v, inv)
	}
	return out
}

func validateMaintenance(req Request, v Volume, state Maintenance) error {
	if req.Name != v.Name || req.Token == "" || req.Token != v.UUID || state.Action == "" {
		return errPlan
	}
	if req.Action == "repair" {
		if !state.CanRepair || state.Action != "check" || req.Confirm != "REPAIR "+v.Name {
			return errors.New("仅允许在本次启动检查过且仍有不一致的 RAID 5/6 上确认修复")
		}
	} else if req.Action != state.Action || req.Confirm != "" {
		return os.ErrInvalid
	}
	return nil
}
func (m *Machine) poolMaintenance(ctx context.Context, req Request) (Reply, error) {
	if !volumeName.MatchString(req.Name) || req.Name == "local" || !slices.Contains([]string{"scrub", "check", "repair"}, req.Action) {
		return Reply{}, os.ErrInvalid
	}
	inv, err := m.Do(ctx, Request{Op: "inventory"})
	if err != nil {
		return Reply{}, err
	}
	i := slices.IndexFunc(inv.Volumes, func(v Volume) bool { return v.Name == req.Name })
	if i < 0 {
		return Reply{}, errPlan
	}
	v := inv.Volumes[i]
	if err := validateMaintenance(req, v, inv.Maintenance[v.Name]); err != nil {
		return Reply{}, err
	}
	members, err := m.resolve(ctx, v)
	if err != nil {
		return Reply{}, err
	}
	dir := filepath.Join(m.volumes, v.Name)
	if isZFS(v.Level) {
		if _, err = m.zfsCheck(ctx, v, members); err != nil {
			return Reply{}, err
		}
		n := poolName(v.Name)
		if m.maintenanceFor(v, inv).Action != "scrub" || !mountSource(dir, "zfs", n, false) || !generationUnchanged(members) {
			return Reply{}, errIdentity
		}
		if _, err = m.r.run(ctx, 20*time.Second, nil, zpool, "scrub", n); err != nil {
			return Reply{}, err
		}
		m.scans.Store(v.UUID, "scrub in progress")
		return Reply{}, nil
	}
	a, err := findArray(v, readArrays())
	if err != nil || mountCandidate(v, a) != nil || a.Sync != "idle" {
		return Reply{}, errIdentity
	}
	if _, err := identify(v.Disks, a.Disks, members); err != nil {
		return Reply{}, err
	}
	source := "/dev/" + a.Device
	if fsid, err := m.filesystemID(ctx, source, v.format()); err != nil || fsid != v.FSID {
		return Reply{}, errFSID
	}
	if !mountSource(dir, v.format(), source, false) || !generationUnchanged(members) {
		return Reply{}, errIdentity
	}
	return m.submitMDCheck(req, v, a, members)
}
func (m *Machine) submitMDCheck(req Request, v Volume, a Array, members []Disk) (Reply, error) {
	// Pin the sysfs directory and recheck values there. Only literal actions may
	// cross this boundary. No device path or array index comes from the request.
	root, err := os.OpenRoot(filepath.Join("/sys/block", a.Device, "md"))
	if err != nil {
		return Reply{}, err
	}
	defer root.Close()
	get := func(k string) string {
		b, e := root.ReadFile(k)
		if e != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	if get("uuid") != v.UUID || get("degraded") != "0" || get("level") != "raid"+v.Level || get("sync_action") != "idle" || get("array_state") != a.State {
		return Reply{}, errIdentity
	}
	op := "check"
	if req.Action == "repair" {
		ticket, ok := m.checks.Load(v.UUID)
		if a.Mismatch == nil || *a.Mismatch == 0 || get("mismatch_cnt") != fmt.Sprint(*a.Mismatch) || !ok || ticket != checkTag(v, members) {
			return Reply{}, errPlan
		}
		op = "repair"
	}
	f, e := root.OpenFile("sync_action", os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return Reply{}, e
	}
	_, e = f.WriteString(op + "\n")
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return Reply{}, errors.New("内核未接受一致性维护请求，请刷新后核对阵列状态")
	}
	if op == "check" {
		m.checks.Store(v.UUID, checkTag(v, members))
	} else {
		m.checks.Delete(v.UUID)
	}
	return Reply{}, nil
}
