package web

import (
	_ "embed"
	"regexp"
	"strings"
)

//go:embed autotask-skin.css
var taskSkin string

// These substitutions apply only to the hashed v2.2.0-rc.1 stylesheet.
// Keep light values as fallbacks. Only match colour declarations, never
// rewrite selectors, URLs, arbitrary files or styles supplied in a task.
var taskPaint = regexp.MustCompile(`\b(?:color|background(?:-color)?|border(?:-(?:bottom|left|top|right))?(?:-color)?):[^;}]+`)
var taskColor = regexp.MustCompile(`(?:#[A-Fa-f0-9]{3}(?:[A-Fa-f0-9]{3})?|\bwhite)\b`)

func themeToken(prop, hex string) string {
	switch {
	case strings.HasPrefix(prop, "border"):
		return "nas-stroke"
	case strings.HasPrefix(prop, "background"):
		switch hex {
		case "white", "#ffffff", "#fff":
			return "nas-paper"
		case "#19243b":
			return "nas-bg"
		case "#d73c4b", "#b72c3a", "#25b480", "#23b783", "#e6a22c", "#e8a134", "#dda04e":
			return ""
		case "#ecf1ff", "#edf1ff", "#e4ebff", "#e9eeff", "#e9efff", "#f2f5ff", "#edf2ff":
			return "nas-tint"
		case "#e3f8f1", "#e3f7fa", "#e8f8f2", "#e8f8f1", "#e0f7f1":
			return "nas-green"
		case "#f1ebff", "#f2edff":
			return "nas-violet"
		case "#ffedf5":
			return "nas-pink"
		case "#ffedf0", "#fff3f6", "#fff3f4", "#fef1f2", "#fff1f3":
			return "nas-bad"
		case "#fff3df", "#fff4e2", "#fffaee", "#ffefdc", "#fff5e1", "#fff3dc", "#fef7eb":
			return "nas-amber"
		case "#c9d2e0", "#b1bed3", "#93a5bf", "#dfe4ef":
			return "nas-stroke"
		case "#f6f8fc", "#fafbfe", "#fbfcff", "#fcfdff", "#f9fafd":
			return "nas-quiet"
		}
		return "nas-hover"
	default:
		switch hex {
		case "white", "#fff", "#ffffff", "#e8eeff", "#e7eeff":
			return ""
		case "#374467", "#17223b", "#142039", "#344158":
			return "nas-text"
		case "#0a9d78", "#087e96", "#098464", "#0fa579", "#198459", "#087c70", "#0b8863", "#0c986c", "#087859":
			return "nas-ok"
		case "#df8923", "#b16a18", "#916018", "#bb6615", "#98601b", "#b47619", "#a5620d", "#9f6313", "#905910":
			return "nas-warning"
		case "#d83f51", "#c53950", "#d83b50", "#d7505c", "#c3364d", "#c53655", "#cd425c", "#bd4b32", "#cc3b4d", "#c32c45", "#b32b3b", "#bd364b", "#d45189":
			return "nas-danger"
		case "#8659df", "#7545cf":
			return "nas-iris"
		case "#1c3eca", "#3f63e9", "#6c87ef", "#5872c0", "#536fe0", "#425abb", "#3d60e4", "#4965be":
			return "nas-primary"
		}
		return "nas-muted"
	}
}

func taskStyles(css string) string {
	return taskPaint.ReplaceAllStringFunc(css, func(prop string) string {
		return taskColor.ReplaceAllStringFunc(prop, func(value string) string {
			token := themeToken(prop, strings.ToLower(value))
			if token == "" {
				return value
			}
			return "var(--" + token + "," + value + ")"
		})
	}) + "\n" + taskSkin
}
