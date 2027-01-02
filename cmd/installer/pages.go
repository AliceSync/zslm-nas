//go:build linux && amd64

package main

import (
	"fmt"
	"image"
	"image/draw"

	"github.com/AliceSync/zslm-nas/internal/version"
)

var stages = []string{"核对硬件与配置", "创建 GPT 分区与文件系统", "复制 Debian 与 作死Nas", "写入网络配置", "安装 BIOS 与 UEFI 引导", "检查文件系统"}

func (a *app) render() {
	a.controls = a.controls[:0]
	a.previous = nil
	if a.page == welcome {
		a.intro()
		return
	}
	a.box(0, 0, width, height, 0, paper)
	draw.Draw(a.RGBA, a.side.Bounds(), a.side, image.Point{}, draw.Src)
	a.logo(30, 33, true)
	a.text(191, 44, 15, 0xe0efff, "v"+version.Number)
	step := map[page]int{adapters: 1, wifi: 1, addressing: 1, storage: 2, memberWarning: 3, confirm: 3, writing: 4, failure: 4, success: 5}[a.page]
	for i, title := range []string{"网络连接", "选择系统盘", "确认安装", "写入系统", "安装完成"} {
		y := 454 + i*52
		bg, fg := 0x244971, white
		if i+1 == step {
			bg, fg = white, blue
		}
		if i+1 < step {
			bg = sea
		}
		a.box(32, y, 32, 32, 16, bg)
		a.centered(32, y, 32, 32, 15, fg, fmt.Sprintf("%02d", i+1))
		a.text(80, y+4, 20, white, title)
	}
	// Keep the complete ID on the dark portion of the 302 px sidebar.
	build := version.Current().ID
	if a.measure(15, "构建  "+build) <= 252 {
		build = "构建  " + build
	}
	a.text(32, 728, 15, 0xcde5ff, build)
	a.text(348, 46, 17, blue, fmt.Sprintf("安装 作死Nas    /    %02d   —   05", step))
	a.text(746, 48, 15, mute, "Tab 切换    Enter 确认    Esc 返回")
	switch a.page {
	case adapters:
		a.adapterPage()
	case wifi:
		a.wifiPage()
	case addressing:
		a.addressPage()
	case storage:
		a.diskPage()
	case confirm:
		a.confirmPage()
	case memberWarning:
		a.memberPage()
	case writing, success, failure:
		a.resultPage()
	}
}

func (a *app) intro() {
	draw.Draw(a.RGBA, a.coast.Bounds(), a.coast, image.Point{}, draw.Src)
	a.box(54, 60, 494, 652, 28, 0x9fc8eb)
	a.box(54, 54, 494, 652, 28, white)
	a.logo(96, 98, false)
	a.box(383, 100, 120, 34, 17, frost)
	a.centered(383, 100, 120, 34, 15, blue, "v"+version.Number)
	a.text(96, 190, 42, ink, "欢迎安装 作死Nas")
	a.text(96, 256, 20, soft, "基于 Debian 13 的个人存储系统")
	a.text(96, 287, 15, mute, "构建  "+version.Current().ID)
	for i, line := range []struct{ title, detail string }{
		{"准备系统盘", "至少 16 GiB，已备份盘上全部数据"},
		{"连接网络", "支持有线或 Wi-Fi，也可离线安装"},
		{"在浏览器中开始使用", "开机后访问屏幕上的地址，创建管理员"},
	} {
		y := 329 + i*73
		a.box(96, y+7, 36, 36, 12, frost)
		a.centered(96, y+7, 36, 36, 17, blue, fmt.Sprint(i+1))
		a.text(150, y, 17, ink, line.title)
		a.text(150, y+28, 15, soft, line.detail)
	}
	a.button("exit", "关机", 96, 566, 102, 54, white, a.off)
	a.button("next", "开始安装   →", 214, 566, 290, 54, blue, a.loadCards)
	a.text(96, 651, 15, soft, "鼠标选择    Tab 切换    Enter 确认    美式键盘")
}

func (a *app) heading(title, detail string) {
	a.text(348, 95, 34, ink, title)
	a.text(348, 154, 17, soft, detail)
}

func (a *app) adapterPage() {
	a.heading("连接到网络", "系统可离线安装。选定网卡后，首次启动只配置这块网卡。")
	a.row("auto", 211, 73, "自动配置有线网络", "开机后所有有线网卡使用 DHCP，可稍后接入网线", a.profile.Card.Name == "", func() { a.chooseNetwork(nic{}) })
	for i := a.offset; i < min(a.offset+3, len(a.interfaces)); i++ {
		c := a.interfaces[i]
		typ, status := "有线", "未接网线"
		if c.Carrier {
			status = "网线已接入"
		}
		if c.Wireless {
			typ, status = "Wi-Fi", "扫描或手动输入网络名"
		}
		a.row(fmt.Sprint("nic", i), 294+(i-a.offset)*79, 72, typ+"     "+c.Name, c.MAC+"    "+status, a.profile.Card == c, func() { a.chooseNetwork(c) })
	}
	if len(a.interfaces) == 0 && a.busy == "" {
		a.text(348, 332, 17, soft, "未检测到实体网卡。检查固件或插入网卡后重新扫描。")
	}
	a.pager(len(a.interfaces), 3, 547)
	a.button("refresh", "重新扫描", 474, 675, 128, 50, white, func() { a.profile = network{}; a.loadCards() })
	a.footer(func() { a.profile = network{}; a.show(welcome, "next") }, "下一步", a.configure)
}

func (a *app) wifiPage() {
	a.heading("连接 Wi-Fi", "支持 WPA2 个人版（AES）。选择网络或输入隐藏的网络名。")
	for i := a.offset; i < min(len(a.names), a.offset+3); i++ {
		name := a.names[i]
		a.row(fmt.Sprint("ssid", i), 206+(i-a.offset)*55, 48, name, "", a.profile.SSID == name, func() {
			a.profile.SSID = name
			a.password = ""
			a.focus = "password"
		})
	}
	a.pager(len(a.names), 3, 374)
	a.field("ssid", "网络名（SSID）", "手动输入或从上方选择", 348, 415, 630, &a.profile.SSID, 32, false)
	a.field("password", "无线密码", "8 至 63 个字符", 348, 510, 630, &a.password, 63, true)
	a.button("refresh", "重新扫描", 474, 675, 128, 50, white, a.search)
	a.footer(func() { a.show(adapters, "next") }, "连接并继续", a.join)
}

func (a *app) addressPage() {
	n := &a.profile
	status := "有线网络"
	if n.Card.Wireless {
		status = "Wi-Fi 已连接"
	}
	a.heading("分配 IPv4 地址", status+"    "+n.Card.Name+"    "+n.Card.MAC)
	a.row("dhcp", 213, 67, "自动获取（DHCP）", "首次开机时向路由器请求地址", !n.Static, func() { n.Static = false; a.focus = "next" })
	a.row("static", 293, 66, "使用静态地址", "适用于需要固定管理地址的网络", n.Static, func() { n.Static = true; a.focus = "address" })
	if n.Static {
		a.field("address", "IPv4 地址与前缀", "192.168.1.20/24", 348, 390, 630, &n.Address, 18, false)
		a.field("gateway", "网关", "192.168.1.1", 348, 493, 305, &n.Gateway, 15, false)
		a.field("dns", "DNS 服务器", "192.168.1.1", 673, 493, 305, &n.DNS, 15, false)
	}
	a.footer(a.leave, "选择系统盘", func() {
		if e := n.validate(); e != nil {
			a.message = e.Error()
			return
		}
		a.loadDisks()
	})
}

func (a *app) diskPage() {
	a.heading("选择系统盘", "整盘安装将清空所选磁盘。建议先断开数据盘，安装后再接回。")
	for i := a.offset; i < min(len(a.drives), a.offset+4); i++ {
		d := a.drives[i]
		info := d.info()
		var choose func()
		if d.available(a.allowMembers) {
			if d.member() {
				info = "将破坏原存储池    /    " + info
			}
			choose = func() { a.picked = d; a.focus = "next" }
		} else {
			info = d.Blocked + "   /   " + info
		}
		a.row(fmt.Sprint("disk", i), 208+(i-a.offset)*82, 74, d.title(), info, a.picked.Name == d.Name, choose)
	}
	if len(a.drives) == 0 && a.busy == "" {
		a.text(348, 298, 20, soft, "未检测到磁盘，请检查控制器、驱动和接线。")
	}
	a.pager(len(a.drives), 4, 550)
	label, color := "允许选择存储池成员盘", white
	if a.allowMembers {
		label, color = "已允许成员盘 · 关闭", danger
	}
	a.button("members", label, 493, 550, 238, 38, color, func() {
		a.allowMembers = !a.allowMembers
		a.picked = disk{}
		a.offset = 0
		a.focus = "members"
		for i, d := range a.drives {
			if d.available(a.allowMembers) {
				a.offset = (i / 4) * 4
				a.focus = fmt.Sprint("disk", i)
				break
			}
		}
	})
	var next func()
	if a.picked.Name != "" && a.picked.available(a.allowMembers) {
		next = a.checkDisk
	}
	a.button("refresh", "重新扫描", 474, 675, 128, 50, white, a.loadDisks)
	a.footer(func() {
		if a.profile.Card.Name == "" {
			a.show(adapters, "next")
		} else {
			a.show(addressing, "next")
		}
	}, "检查安装选项", next)
}

func (a *app) memberPage() {
	d := a.picked
	a.heading("确认使用存储池成员盘", "此磁盘带有阵列、逻辑卷或存储池签名。")
	a.box(348, 209, 630, 137, 17, white)
	a.text(370, 228, 20, ink, a.fit(20, d.title(), 590, false))
	a.text(370, 269, 17, soft, a.fit(17, d.info(), 590, false))
	sig := d.block
	for _, c := range d.Children {
		if c.member() {
			sig = c
			break
		}
	}
	a.text(370, 305, 17, blue, a.fit(17, sig.FSType+"   "+sig.Label+"   "+sig.UUID, 590, false))
	a.box(348, 375, 630, 177, 16, warm)
	for i, line := range []string{"安装会清除此盘上的成员签名和所有分区。", "原存储池可能因此降级或永久丢失全部数据。", "如要保留原有文件，请返回并选择其他磁盘。", "只有已做好独立备份并接受损失时才继续。"} {
		a.text(370, 395+35*i, 17, danger, line)
	}
	a.footer(func() { a.show(storage, "members") }, "仍使用此磁盘", a.acceptMember)
}

func (a *app) confirmPage() {
	d := a.picked
	a.heading("确认安装", "请核对设备名、容量和序列号。写入开始后无法撤销。")
	a.box(348, 198, 630, 105, 17, white)
	a.text(370, 208, 20, ink, a.fit(20, d.title(), 590, false))
	a.text(370, 241, 17, soft, a.fit(17, d.info(), 590, false))
	a.text(370, 271, 17, blue, a.fit(17, a.profile.label(), 590, false))
	if limit := d.maxSystemGiB(); limit == 0 {
		a.text(348, 327, 17, ink, "此磁盘仅可整盘用于系统")
		a.text(348, 360, 17, soft, "系统分区至少 16 GiB，未预留数据区")
	} else {
		a.field("systemSize", "系统分区 GiB", "留空用整盘", 348, 317, 206, &a.allocation, 8, false)
		hint := fmt.Sprintf("可选 16 至 %d GiB，留空使用整盘", limit)
		if limit == minSystemGiB {
			hint = "可选 16 GiB，留空使用整盘"
		}
		if limit >= 32 {
			hint = "推荐 32 GiB，留空使用整盘"
		}
		description, color := "整盘用于系统，未预留数据区", blue
		if choice, e := d.allocation(a.allocation); e != nil {
			color = danger
			description = fmt.Sprintf("请输入 16 至 %d 之间的整数", limit)
			if limit == minSystemGiB {
				description = "请输入 16 或清空输入框"
			}
		} else if choice.systemGiB > 0 {
			description = fmt.Sprintf("预留 %.1f GiB，安装后手动建池", float64(d.Size-(choice.systemGiB<<30)-bootReserve)/(1<<30))
		}
		a.text(575, 327, 17, soft, hint)
		a.text(575, 360, 17, color, description)
	}
	a.box(348, 404, 630, 40, 12, warm)
	a.text(369, 413, 17, danger, "此磁盘上的所有分区、文件和原有操作系统都将被清除。")
	a.field("typed", "输入设备名 "+d.Name+" 确认清空", "区分大小写", 348, 452, 630, &a.typed, 32, false)
	fg, line := ink, stroke
	if a.focus == "agree" {
		line = blue
	}
	a.outline(348, 562, 24, 24, 6, white, line, 2)
	if a.agree {
		a.box(353, 567, 14, 14, 4, blue)
		fg = blue
	}
	if a.focus == "agree" {
		a.outline(343, 557, 34, 34, 9, frost, blue, 2)
		a.centered(343, 557, 34, 34, 17, blue, "✓")
		if !a.agree {
			a.box(349, 563, 22, 22, 5, white)
		}
	}
	a.text(388, 563, 17, fg, "我已备份所需数据，允许清空 "+d.path())
	a.control("agree", 345, 550, 630, 46, func() {
		a.agree = !a.agree
		if a.agree && a.typed == d.Name {
			a.focus = "next"
		}
	})
	var next func()
	if _, err := d.allocation(a.allocation); err == nil && a.typed == d.Name && a.agree {
		next = a.start
	}
	a.footer(func() { a.picked.memberConfirmed = false; a.show(storage, "next") }, "清空并安装", next)
}

func (a *app) resultPage() {
	if a.page == success {
		a.heading("安装完成", "系统盘已通过检查。请移除安装介质，选择重启或关机。")
		a.box(348, 216, 630, 264, 18, white)
		for i, str := range []string{
			"从系统盘启动，在登录提示上方查看 HTTPS 地址。",
			"用浏览器打开该地址，核对证书指纹。",
			"立即创建首位管理员，再开放其他设备的访问。",
		} {
			y := 244 + i*78
			a.box(373, y, 42, 42, 14, frost)
			a.centered(373, y, 42, 42, 17, blue, fmt.Sprint(i+1))
			a.text(433, y+11, 17, ink, str)
		}
		a.text(348, 521, 17, danger, "首个成功提交的人将成为管理员，请在可信网络内初始化。")
		a.button("exit", "关机", 624, 675, 144, 50, white, a.off)
		a.button("restart", "立即重启", 784, 675, 194, 50, blue, a.restart)
		return
	} else if a.page == failure {
		a.heading("安装未完成", "请记录失败步骤，关机后检查设备和安装介质。")
		a.box(348, 233, 630, 165, 17, warm)
		a.text(372, 266, 20, danger, stages[a.stage])
		a.text(372, 323, 17, ink, a.fit(17, a.message, 576, false))
		if a.stage > 0 {
			a.text(348, 455, 17, soft, "所选磁盘可能已被修改，重试前请重新核对目标。")
		}
	} else {
		a.heading("正在安装 作死Nas", "安装期间请勿断电、移除安装介质或插拔磁盘。")
		a.box(348, 226, 630, 12, 6, stroke)
		a.box(348, 226, (a.stage+1)*90, 12, 6, blue)
		for i, s := range stages {
			fill, txt := stroke, mute
			if i < a.stage {
				fill, txt = sea, soft
			}
			if i == a.stage {
				fill, txt = blue, ink
			}
			y := 277 + 53*i
			a.box(351, y+6, 12, 12, 6, fill)
			a.text(383, y, 17, txt, s)
		}
		a.text(348, 666, 17, soft, a.fit(17, a.picked.title(), 620, false))
		return
	}
	a.button("exit", "关机", 784, 675, 194, 50, blue, a.off)
}
