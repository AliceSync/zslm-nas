//go:build linux && amd64

package main

import (
	"fmt"
	"image"
	"slices"
	"strings"
	"unicode/utf8"
)

type page int

const (
	welcome page = iota
	adapters
	wifi
	addressing
	storage
	confirm
	writing
	success
	failure
	memberWarning
)

type control struct {
	id    string
	rect  image.Rectangle
	click func()
	value *string
	limit int
}

type app struct {
	*canvas
	page          page
	source        string
	preview       bool
	controls      []control
	focus         string
	previous      func()
	notify        chan func()
	message, busy string
	done          bool
	reboot        bool

	interfaces   []nic
	profile      network
	names        []string
	password     string
	drives       []disk
	picked       disk
	offset       int
	typed        string
	allocation   string
	agree        bool
	allowMembers bool
	stage        int
}

func (a *app) show(p page, focus string) {
	a.page, a.focus, a.offset, a.message = p, focus, 0, ""
	a.agree = false
	a.typed = ""
	a.allocation = ""
	if p == confirm && a.picked.canSplit(32) {
		a.allocation = "32"
	}
	a.password = ""
}

func (a *app) loadCards() {
	a.show(adapters, "next")
	a.busy = "正在识别网卡…"
	go func() {
		list := cards()
		a.notify <- func() { a.interfaces = list; a.busy = "" }
	}()
}

func (a *app) loadDisks() {
	a.picked = disk{}
	a.allowMembers = false
	a.drives = nil
	a.show(storage, "")
	a.busy = "正在检查磁盘…"
	go func() {
		list, e := disks(a.source)
		a.notify <- func() {
			a.busy = ""
			if e != nil {
				a.message = e.Error()
			}
			a.drives = list
			if len(list) > 0 && list[0].Blocked == "" {
				a.focus = "disk0"
			} else {
				a.focus = "members"
			}
		}
	}()
}

func (a *app) chooseNetwork(card nic) {
	if card != a.profile.Card {
		a.profile = network{Card: card}
	}
	a.focus = "next"
}

func (a *app) configure() {
	switch {
	case a.profile.Card.Name == "":
		a.loadDisks()
	case a.profile.Card.Wireless:
		a.show(wifi, "ssid")
		a.names = nil
		a.search()
	default:
		a.show(addressing, "next")
	}
}

func (a *app) search() {
	card := a.profile.Card
	a.busy = "正在扫描附近的无线网络…"
	go func() {
		list, e := scan(card)
		a.notify <- func() {
			a.busy, a.message, a.offset = "", "", 0
			a.names = list
			if e != nil {
				a.message = e.Error()
			} else if len(list) == 0 {
				a.message = "未发现网络，可手动输入网络名"
			}
		}
	}()
}

func (a *app) join() {
	n, pw := a.profile, a.password
	a.password = ""
	a.busy = "正在验证无线连接…"
	go func() {
		key, e := connect(n, pw)
		a.notify <- func() {
			a.busy = ""
			if e != nil {
				a.message = e.Error()
				a.focus = "password"
				return
			}
			a.profile.PSK = key
			a.show(addressing, "next")
		}
	}()
}

func (a *app) leave() {
	card := a.profile.Card
	a.profile.PSK = ""
	if card.Wireless {
		a.busy = "正在断开无线连接…"
		go func() {
			disconnect(card)
			a.notify <- func() { a.busy = ""; a.show(adapters, "next") }
		}()
		return
	}
	a.show(adapters, "next")
}

func (a *app) checkDisk() {
	a.picked.memberConfirmed = false
	if a.page != storage || a.picked.Name == "" || !a.picked.available(a.allowMembers) {
		return
	}
	if a.picked.member() {
		a.show(memberWarning, "back")
		return
	}
	a.show(confirm, "typed")
}
func (a *app) acceptMember() {
	if a.page != memberWarning || !a.allowMembers || !a.picked.member() || !a.picked.available(true) {
		return
	}
	a.picked.memberConfirmed = true
	a.show(confirm, "typed")
}

func (a *app) start() {
	d, n, typed := a.picked, a.profile, a.typed
	if a.preview || !a.agree || d.Name == "" || !d.available(a.allowMembers && d.memberConfirmed) || typed != d.Name || a.page != confirm {
		return
	}
	var e error
	d, e = d.allocation(a.allocation)
	if e != nil {
		a.message = e.Error()
		return
	}
	a.show(writing, "")
	go func() {
		err := install(d, typed, n, func(i int) {
			a.notify <- func() { a.stage = i }
		})
		a.notify <- func() {
			a.profile.PSK = ""
			if err != nil {
				a.show(failure, "exit")
				a.message = err.Error()
				return
			}
			a.show(success, "restart")
		}
	}()
}

func (a *app) off() { a.done, a.reboot = true, false }

func (a *app) restart() {
	if a.page == success {
		a.done, a.reboot = true, true
	}
}

func (a *app) control(id string, x, y, w, h int, click func()) {
	if a.busy != "" || click == nil {
		return
	}
	a.controls = append(a.controls, control{id, image.Rect(x, y, x+w, y+h), click, nil, 0})
}

func (a *app) index() int {
	return slices.IndexFunc(a.controls, func(c control) bool { return a.focus == c.id })
}

func (a *app) pointer(x, y int) {
	for _, c := range a.controls {
		if image.Pt(x, y).In(c.rect) {
			a.focus = c.id
			a.message = ""
			c.click()
			return
		}
	}
}

func (a *app) key(key string) {
	if a.busy != "" || len(a.controls) == 0 {
		return
	}
	idx := a.index()
	var current control
	if idx >= 0 {
		current = a.controls[idx]
	}
	switch key {
	case "escape":
		if a.previous != nil {
			a.previous()
		}
	case "tab", "down", "right", "up", "left", "reverse":
		move := 1
		if key == "reverse" || key == "up" || key == "left" {
			move = -1
		}
		if idx < 0 && move < 0 {
			idx = 0
		}
		a.focus = a.controls[(idx+move+len(a.controls))%len(a.controls)].id
	case "enter":
		if current.value != nil {
			a.key("tab")
		} else if current.click != nil {
			a.message = ""
			current.click()
		}
	case "backspace":
		if current.value != nil && *current.value != "" {
			_, n := utf8.DecodeLastRuneInString(*current.value)
			*current.value = (*current.value)[:len(*current.value)-n]
			a.message = ""
		}
	default:
		if current.value != nil && len(key) == 1 && key[0] >= 32 && key[0] <= 126 && len(*current.value) < current.limit {
			*current.value += key
			a.message = ""
		} else if current.value == nil && key == " " && current.id == "agree" {
			current.click()
		}
	}
}

func (a *app) button(id, label string, x, y, w, h, fill int, click func()) {
	fg, line, bg := white, fill, fill
	if fill == white {
		fg, line = blue, stroke
	}
	if click == nil || a.busy != "" {
		bg, line, fg = 0xe3ebf5, 0xe3ebf5, 0x748aa1
	} else if a.focus == id {
		a.outline(x-5, y-5, w+10, h+10, 18, paper, 0x79b6fa, 2)
	}
	a.outline(x, y, w, h, 13, bg, line, 1)
	a.centered(x, y, w, h, 17, fg, label)
	a.control(id, x, y, w, h, click)
}

func (a *app) field(id, label, placeholder string, x, y, w int, val *string, limit int, hidden bool) {
	a.text(x, y, 15, soft, label)
	line, weight := stroke, 1
	if a.focus == id {
		line, weight = blue, 2
	}
	a.outline(x, y+29, w, 50, 12, white, line, weight)
	s, fg := *val, ink
	if hidden {
		s = strings.Repeat("•", len(s))
	}
	if s == "" {
		s, fg = placeholder, mute
	}
	s = a.fit(17, s, w-36, true)
	a.text(x+15, y+44, 17, fg, s)
	if a.focus == id {
		pos := 0
		if *val != "" {
			pos = a.measure(17, s) + 2
		}
		a.box(x+14+pos, y+42, 2, 25, 0, blue)
	}
	if a.busy == "" {
		a.controls = append(a.controls, control{id, image.Rect(x, y+29, x+w, y+79), func() {}, val, limit})
	}
}

func (a *app) row(id string, y, h int, title, sub string, selected bool, click func()) {
	line, bg, t := stroke, white, ink
	if selected {
		line, bg, t = 0x89baff, frost, blue
	}
	if click == nil {
		bg, t = 0xf0f3f7, mute
	}
	weight := 1
	if a.focus == id && click != nil {
		weight, line = 2, blue
	}
	a.outline(348, y, 630, h, 14, bg, line, weight)
	cy := y + h/2
	if click != nil {
		a.outline(369, cy-10, 20, 20, 10, white, line, 2)
		if selected {
			a.box(374, cy-5, 10, 10, 5, blue)
		}
	} else {
		a.box(371, cy-1, 16, 2, 0, mute)
	}
	start := cy - 10
	if sub != "" {
		start -= 13
	}
	a.text(405, start, 17, t, a.fit(17, title, 550, false))
	if sub != "" {
		a.text(405, start+27, 15, soft, a.fit(15, sub, 550, false))
	}
	a.control(id, 348, y, 630, h, click)
}

func (a *app) pager(total, per, y int) {
	if total <= per {
		return
	}
	a.text(348, y+7, 15, soft, fmt.Sprintf("第 %d / %d 页", a.offset/per+1, (total+per-1)/per))
	var prev, next func()
	if a.offset > 0 {
		prev = func() { a.offset -= per; a.focus = "" }
	}
	if a.offset+per < total {
		next = func() { a.offset += per; a.focus = "" }
	}
	a.button("earlier", "上一页", 774, y, 96, 36, white, prev)
	a.button("later", "下一页", 882, y, 96, 36, white, next)
}

func (a *app) footer(back func(), label string, forward func()) {
	a.previous = back
	a.box(348, 642, 630, 1, 0, stroke)
	if back != nil {
		a.button("back", "返回", 348, 675, 108, 50, white, back)
	}
	if a.message != "" {
		a.text(348, 604, 17, danger, a.fit(17, a.message, 620, false))
	}
	if a.busy != "" {
		a.text(348, 604, 17, blue, a.busy)
	}
	bg := blue
	if a.page == confirm || a.page == memberWarning {
		bg = danger
	}
	a.button("next", label, 784, 675, 194, 50, bg, forward)
}
