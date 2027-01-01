package web

import (
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// A personal, bounded projection of the existing audit trail. A transfer ID,
// a remote address, another user's event or an error detail never belongs here.
type fileEvent struct {
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	OK     bool      `json:"ok"`
}

var activityNames = map[string]string{
	interruptedFileJob: interruptedFileJob,
	"文件 · size":        "目录统计", "文件 · checksum": "计算校验值", "文件 · preview": "预览压缩包", "文件 · pack": "压缩", "文件 · extract": "解压",
	"文件 · move": "移动或重命名", "文件 · copy": "复制", "文件 · mkdir": "新建文件夹", "文件 · trash": "移入回收站", "文件 · purge": "永久删除", "文件 · restore": "还原", "文件 · sha256": "校验文件",
	"读取文件": "读取文件", "上传文件": "上传", "更新文件": "更新文件", "打包下载": "打包下载", "完成分块上传": "上传", "取消分块上传": "取消上传", "写入上传分块": "写入分块",
}

func (s *Server) recentFiles(user string) []fileEvent {
	state := s.store.Snapshot()
	rows := make([]fileEvent, 0, 64)
	for _, ev := range s.audit.list(user, false, 2048) {
		action, ok := activityNames[ev.Action]
		if !ok || ev.Target == "" {
			continue
		}
		target := ev.Target
		for _, p := range strings.Split(target, " → ") {
			if ev.Action != interruptedFileJob && (!model.Clean(p) || !state.Can(user, p, model.Browse)) {
				target = "目录权限已变更"
				break
			}
		}
		rows = append(rows, fileEvent{ev.Time, action, target, ev.OK})
		if len(rows) == 100 {
			break
		}
	}
	return rows
}
