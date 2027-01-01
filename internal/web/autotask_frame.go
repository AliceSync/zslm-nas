package web

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

//go:embed autotask-bridge.js
var taskBridge string

// Only pinned, verified public assets reach this adapter. A release change
// requires reviewing the startup flow and rebuilding the asset digest.
func cutSection(src, left, right, sub string) string {
	a, tail, ok := strings.Cut(src, left)
	if !ok {
		return ""
	}
	_, b, ok := strings.Cut(tail, right)
	if !ok {
		return ""
	}
	return a + sub + right + b
}
func taskAppJS(src string) string {
	src = cutSection(src, "function extractLogin(", "async function api(", "function lock(){globalThis.nasTask.fail()}\n")
	src = cutSection(src, "async function login(", "function clock()", "")
	src = cutSection(src, "    case 'logout':", "\n  }\n}\ndocument.addEventListener('click'", "    case 'logout':globalThis.nasTask.close();break;")
	src = cutSection(src, "async function boot(){", "\nboot();", "async function boot(){try{await refresh(true);globalThis.nasTask.ready()}catch{globalThis.nasTask.fail()}}")
	src = strings.NewReplacer(
		"let session = sessionStorage.getItem('autotask-session') || '';", "const session = true;",
		"if(session) headers.Authorization='Bearer '+session;", "",
		"$('#address').textContent=location.host;", "",
		"$('#loginArt').innerHTML=artwork();", "",
		"await fetch('/api'+path", "await globalThis.nasTask.call('/api'+path",
		"Object.entries(types).map(([k,[name,,desc]])", "Object.entries(types).filter(([k])=>!['command','script'].includes(k)).map(([k,[name,,desc]])",
		",program:'本机程序'", "",
		"if(type==='script'||type==='command')categories.push('program');", "if(type==='script'||type==='command')return false;",
		"本机脚本与指令可选用代理环境变量，实际效果取决于程序是否支持。", "系统代理密码不会传给本实例。",
		"退出登录", "关闭面板",
		"'监听地址',location.host", "'接入方式','作死Nas · 隔离通道'",
		"在「实例设置」或任务编辑器右上角调整。权限按实例保存，新开权限只供新提交的操作使用。收回权限会停止依赖它的操作。", "由作死Nas 控制网络。回环代理仅连接隔离出口，无法访问宿主机。私有状态盘限 1 GiB。",
	).Replace(src)
	if strings.Contains(src, "sessionStorage") || strings.Contains(src, "fetch(") || !strings.Contains(src, "nasTask.call(") || !strings.Contains(src, "nasTask.ready()") {
		return ""
	}
	return src
}

// The reviewed release has per-task route fields. There is no direct
// interface in the jail, so expose only the actual NAS-managed choices.
func taskNetworkJS(src string) string {
	a, _, ok := strings.Cut(src, "export function netBrief(")
	if !ok {
		return ""
	}
	return a + `export function netBrief(){return '作死Nas · 受控网络'}
export function networkFields(){return '<p class="hint">代理、DNS 和允许的目标由作死Nas 统一控制。请在系统设置的附加组件中管理网络。</p>'}
export function readNetwork(){return {proxy:{mode:'inherit'},dns:{mode:'inherit'}}}
export function mountNetwork(ctx,root){const n=$('[data-route-label]',root);if(n)n.textContent=netBrief()}
export async function saveSettings(ctx,settings){await ctx.api('/settings','PUT',settings);await ctx.refresh()}
export function globalNetwork(){toast('请在系统设置的附加组件中调整 AutoTask 网络权限')}
`
}
func taskPermissionsJS(src string) string {
	a, _, ok := strings.Cut(src, "export async function changePermission(")
	if !ok {
		return ""
	}
	return strings.NewReplacer(
		"更改对整个实例立即生效，下次启动仍会保留。", "出站受作死Nas 网络授权控制，默认禁用。",
		"自动保存", "由作死Nas 管理",
		"关闭后会停止依赖该权限的操作。已完成的外部操作无法撤回。", "组件禁止执行命令和连接内网，只能经隔离出口转发。",
		"type=\"button\" role=\"switch\" data-act=\"permission\"", "type=\"button\" disabled role=\"switch\" data-act=\"permission\"",
		"button.setAttribute('aria-disabled',String(!!pending));", "button.setAttribute('aria-disabled','true');",
		"button.title=(on?'关闭':'开启')+rights[name].name;", "button.title='作死Nas 已限制';",
	).Replace(a) + "export async function changePermission(){toast('作死Nas 已限制此权限',true)}\n"
}

func buildTaskFrame(raw []byte, id, nonce string) (string, error) {
	if _, e := addon.ValidateBundle(raw); e != nil {
		return "", e
	}
	if !secure.Hex(id, 16) || nonce == "" {
		return "", addon.ErrRequest
	}
	var assets map[string]string
	if json.Unmarshal(raw, &assets) != nil {
		return "", addon.ErrDigest
	}
	encode := func(src string) string { return base64.StdEncoding.EncodeToString([]byte(src)) }
	imports := map[string]string{}
	for name, js := range assets {
		if !strings.HasSuffix(name, ".js") {
			continue
		}
		switch name {
		case "app.js":
			js = taskAppJS(js)
		case "editor.js":
			js = strings.Replace(js, "Object.entries(actions).map(([k,label])", "Object.entries(actions).filter(([k])=>!['command','script'].includes(k)).map(([k,label])", 1)
		case "permissions.js":
			js = taskPermissionsJS(js)
		case "network.js":
			js = taskNetworkJS(js)
		}
		if js == "" {
			return "", addon.ErrDigest
		}
		js = strings.ReplaceAll(js, "from './", "from 'autotask/")
		imports["autotask/"+name] = "data:text/javascript;base64," + encode(js)
	}
	table, err := json.Marshal(map[string]any{"imports": imports})
	if err != nil {
		return "", err
	}
	icon := "data:image/svg+xml;base64," + encode(assets["favicon.svg"])
	bridge := strings.ReplaceAll(taskBridge, "__FRAME_ID__", id)
	tags := fmt.Sprintf(`<script nonce="%[1]s">%[2]s</script>
 <script nonce="%[1]s" type="importmap">%[3]s</script>
 <script nonce="%[1]s" type="module">import "autotask/app.js"</script>`, nonce, bridge, table)
	page := cutSection(assets["index.html"], `<main id="gate"`, `<div id="shell"`, `<div id="gate" hidden></div>`)
	page = strings.NewReplacer(
		"/favicon.svg", icon,
		`<link rel="stylesheet" href="/style.css">`, `<style nonce="`+nonce+`">`+taskStyles(assets["style.css"])+"</style>",
		`<script type="module" src="/app.js"></script>`, tags,
		"退出登录", "关闭面板",
	).Replace(page)
	if !strings.Contains(page, bridge) || strings.Contains(page, `src="/`) {
		return "", addon.ErrDigest
	}
	return page, nil
}

func (s *Server) taskFrame(w http.ResponseWriter, r *http.Request, a session) error {
	id := r.URL.Query().Get("id")
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" && dest != "iframe" || !secure.Hex(id, 16) {
		return os.ErrPermission
	}
	raw, e := addon.Bundle(r.Context())
	if e != nil {
		return e
	}
	nonce := rand.Text()
	page, e := buildTaskFrame(raw, id, nonce)
	if e != nil {
		return e
	}
	if e = s.alive(a); e != nil {
		return e
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; script-src 'nonce-%[1]s' 'strict-dynamic'; style-src 'nonce-%[1]s'; img-src data:; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'none'; sandbox allow-scripts allow-downloads", nonce))
	h.Set("X-Frame-Options", "SAMEORIGIN")
	_, _ = w.Write([]byte(page))
	return nil
}
