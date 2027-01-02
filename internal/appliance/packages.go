package appliance

import (
	"context"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const aptCache = "/usr/bin/apt-cache"
const maxChanges = 512

type Selection struct {
	Remove  bool     `json:"remove,omitempty"`
	Names   []string `json:"names"`
	Upgrade bool     `json:"upgrade"`
}
type PackagePlan struct {
	InstalledBytes int64     `json:"installedBytes,omitempty"`
	Selection      Selection `json:"selection"`
	Changes        []Package `json:"changes,omitempty"`
	Owner          string    `json:"owner,omitempty"`
	ID             string    `json:"id,omitempty"`
	Until          time.Time `json:"until,omitzero"`
}

// Debian package names only. No glob, apt patterns, suites, paths, versions,
// architecture selectors or package removal suffixes from the API.
var installName = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,157}[a-z0-9+]$`)
var errSelected = errors.New("请填写 1 至 32 个不同的 Debian 包名，不接受路径、版本或安装选项")
var errChangedPlan = errors.New("软件包预览已失效或依赖有变化，请重新预览")

func (s Selection) valid() bool {
	if s.Upgrade && s.Remove || len(s.Names) == 0 || len(s.Names) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, name := range s.Names {
		if !installName.MatchString(name) || name == "zslm-nas" || name == "zslm-nas-server" || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
func (r Report) applyPlan(req Request, now time.Time) (*PackagePlan, error) {
	p := r.Plan
	if r.Status != "ok" || r.Kind != "package-plan" || p == nil || r.BootID != bootID() ||
		!secure.Hex(req.PlanID, 16) || p.ID != req.PlanID || !secure.Hex(req.Owner, 32) || p.Owner != req.Owner ||
		!p.Selection.valid() || len(p.Changes) == 0 || len(p.Changes) > maxChanges || !now.Before(p.Until) || now.Before(r.Started) {
		return nil, errChangedPlan
	}
	return p, nil
}
func newPackagePlan(req Request) (*PackagePlan, error) {
	if !req.Selection.valid() || !secure.Hex(req.Owner, 32) || req.PlanID != "" {
		return nil, errSelected
	}
	return &PackagePlan{Selection: req.Selection, Owner: req.Owner}, nil
}
func (p *PackagePlan) reviewed(changes []Package, now time.Time) {
	p.Changes = changes
	p.ID = secure.Random(16)
	p.Until = now.Add(10 * time.Minute)
}

// Bind each exact name to its candidate from the same restricted APT view.
// This also prevents apt-get's legacy fallback to a regular expression.
func candidates(raw string, s Selection) ([]string, error) {
	if s.Remove || !s.valid() {
		return nil, errSelected
	}
	selected := map[string]string{}
	current := ""
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			label, ok := strings.CutSuffix(line, ":")
			name := strings.TrimSuffix(label, ":amd64")
			if !ok || !slices.Contains(s.Names, name) {
				return nil, errSelected
			}
			if _, ok := selected[name]; ok {
				return nil, errSelected
			}
			selected[name] = ""
			current = name
			continue
		}
		if str, ok := strings.CutPrefix(strings.TrimSpace(line), "Candidate: "); ok {
			if current == "" || selected[current] != "" || !packageVersion.MatchString(str) {
				return nil, errSelected
			}
			selected[current] = str
		}
	}
	action := []string{"install"}
	if s.Upgrade {
		action = append(action, "--only-upgrade")
	}
	for _, name := range s.Names {
		if selected[name] == "" {
			return nil, errors.New("受管源未提供可用版本，请检查软件包名称")
		}
		action = append(action, name+"="+selected[name])
	}
	return action, nil
}

func (m *Engine) selectedAction(ctx context.Context, p *PackagePlan) ([]string, []Package, error) {
	if p == nil || p.Selection.Remove || !p.Selection.valid() {
		return nil, nil, errSelected
	}
	if !m.trusted() {
		return nil, nil, os.ErrPermission
	}
	options := []string{"-o", "Dir::Etc::sourcelist=" + source, "-o", "Dir::Etc::sourceparts=-", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "policy"}
	raw, err := m.quick(ctx, aptCache, append(options, p.Selection.Names...)...)
	if err != nil {
		return nil, nil, err
	}
	action, err := candidates(raw, p.Selection)
	if err != nil {
		return nil, nil, err
	}
	if p.Selection.Upgrade {
		installed, e := m.installedPackages(ctx)
		if e != nil {
			return nil, nil, e
		}
		for _, name := range p.Selection.Names {
			if installed[name] == "" && installed[name+":amd64"] == "" {
				return nil, nil, errors.New("所选更新包含尚未安装的软件包")
			}
		}
	}
	changes, err := m.plan(ctx, action)
	if err != nil {
		return nil, nil, err
	}
	if len(changes) == 0 {
		return action, nil, nil
	}
	if len(changes) > maxChanges {
		return nil, nil, errors.New("软件包计划超过 512 项，请分批处理")
	}
	matched := false
	for _, pkg := range changes {
		name := strings.TrimSuffix(pkg.Name, ":amd64")
		if slices.Contains(p.Selection.Names, name) {
			if !slices.Contains(action, name+"="+pkg.To) || p.Selection.Upgrade && pkg.From == "" {
				return nil, nil, errChangedPlan
			}
			matched = true
		}
	}
	if !matched {
		return nil, nil, errChangedPlan
	}
	return action, changes, nil
}
