package version

import (
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Set by the offline packaging scripts. GitHub release checks use
// semantic versions. A locally verified installer also carries the build
// time and input digest, including when rebuilt from the source archive.
var stamp string

type Build struct {
	ID       string `json:"id"`
	At       string `json:"at,omitempty"`
	Revision string `json:"revision"`
	Source   string `json:"source,omitempty"`
	Go       string `json:"go"`
	Target   string `json:"target"`
}

var buildPattern = regexp.MustCompile(`^[0-9]{1,10}\.(local|([a-f0-9]{40}|[a-f0-9]{64})(-dirty)?)\.[a-f0-9]{64}$`)

func Parse(value string) (b Build, ok bool) {
	if !buildPattern.MatchString(value) {
		return b, false
	}
	parts := strings.Split(value, ".")
	epoch, e := strconv.ParseInt(parts[0], 10, 64)
	if e != nil {
		return b, false
	}
	t := time.Unix(epoch, 0).UTC()
	b.At = t.Format(time.RFC3339)
	b.Revision = parts[1]
	b.Source = parts[2]
	b.ID = t.Format("20060102.150405") + "-" + parts[2][:12]
	return b, true
}

// NewerBuild compares builds of the same release only. Repacking the same
// inputs or having no stamp must not produce an update or enable a replay.
func NewerBuild(current Build, at, source string) bool {
	return current.At != "" && len(current.Source) == 64 && len(source) == 64 &&
		at > current.At && source != current.Source
}

func Current() Build {
	b, ok := Parse(stamp)
	b.Go = runtime.Version()
	b.Target = runtime.GOOS + "/" + runtime.GOARCH
	if ok {
		return b
	}
	b.ID = "local"
	b.Revision = "local"
	// Ordinary go build also records VCS state when built in a checkout.
	if info, ok := debug.ReadBuildInfo(); ok {
		dirty := ""
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				if len(setting.Value) >= 12 {
					b.Revision = setting.Value
					b.ID = setting.Value[:12]
				}
			case "vcs.modified":
				if setting.Value == "true" {
					dirty = "-dirty"
				}
			}
		}
		b.Revision += dirty
		b.ID += dirty
	}
	return b
}
