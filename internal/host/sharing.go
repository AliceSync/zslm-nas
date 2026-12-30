package host

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
)

const shareUnit = "zslm-nas-sftp.service"

type SFTPStatus struct {
	Enabled     bool   `json:"enabled"`
	Running     bool   `json:"running"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func (m *Machine) shareService(ctx context.Context, req Request) (Reply, error) {
	if m.appliance == nil || !appliance.Enabled() {
		return Reply{}, os.ErrPermission
	}
	return controlSFTP(ctx, m.r, req.Action, m.appliance.HostFingerprint())
}

func controlSFTP(ctx context.Context, r runner, action, fingerprint string) (result Reply, err error) {
	if action == "enable" {
		if fingerprint == "" {
			return Reply{}, errors.New("无法核实 SSH 主机密钥，拒绝启动 SFTP")
		}
		// A partial start or a failed state probe must not leave an
		// unverified listener enabled across subsequent boots.
		defer func() {
			if err != nil {
				_, _ = r.run(context.WithoutCancel(ctx), 20*time.Second, nil, systemctl, "disable", "--now", shareUnit)
			}
		}()
	}
	switch action {
	case "enable", "disable":
		// Neither service name, flags nor a configuration path are supplied by
		// the browser. The administrator's SSH daemon is a separate unit.
		if _, e := r.run(ctx, 30*time.Second, nil, systemctl, action, "--now", shareUnit); e != nil {
			return Reply{}, errors.New("SFTP 状态变更失败，请检查独立服务日志和 2022 端口")
		}
	case "status":
	default:
		return Reply{}, os.ErrPermission
	}
	raw, e := r.run(ctx, 8*time.Second, nil, systemctl, "show", "--no-pager", "--property=Id,ActiveState,UnitFileState,LoadState", shareUnit)
	list := parseServices(string(raw))
	if e != nil || len(list) != 1 || list[0].Name != shareUnit || list[0].Load != "loaded" {
		return Reply{}, errors.New("未能获取 SFTP 服务状态")
	}
	unit := list[0]
	status := SFTPStatus{Running: unit.Active == "active", Enabled: unit.Enabled == "enabled", Fingerprint: fingerprint}
	if action == "enable" && (!status.Enabled || !status.Running) || action == "disable" && (status.Enabled || status.Running) {
		return Reply{}, errors.New("SFTP 未达到预期运行状态，请检查端口与服务日志")
	}
	return Reply{SFTP: &status}, nil
}
