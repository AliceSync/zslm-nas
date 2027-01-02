package appliance

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestPackageOwnership(t *testing.T) {
	m := harness(t)
	ctx := t.Context()
	list := []Package{{"editor", "", "2"}, {"libedit:amd64", "", "1"}, {"external", "1", "2"}, {"linux-image-amd64", "", "6.12"}}
	job := &Report{Kind: "package-apply", Plan: &PackagePlan{Selection: Selection{Names: []string{"editor", "external"}}}}
	pending, e := m.beginInstall(ctx, job, []string{"install", "editor=2"}, list)
	if e != nil || len(pending) != 2 || !pending["editor"].Pending || pending["editor"].Origin != "direct" || pending["libedit"].Origin != "dependency" {
		t.Fatal(pending, e)
	}
	oldRun := m.run
	m.run = func(ctx context.Context, d time.Duration, in io.Reader, cmd string, args ...string) (string, error) {
		if cmd == "/usr/bin/dpkg-query" {
			return "editor\tinstalled\t2\nlibedit:amd64\tinstalled\t1\nexternal\tinstalled\t2\nlinux-image-amd64\tinstalled\t6.12", nil
		}
		return oldRun(ctx, d, in, cmd, args...)
	}
	inv, e := m.inventory(ctx)
	if e != nil || len(inv.Managed) != 2 || inv.Managed["editor"].Protected == "" {
		t.Fatal(inv, e)
	}
	if e = m.finishInstall(ctx, pending, list); e != nil {
		t.Fatal(e)
	}
	inv, e = m.inventory(ctx)
	if e != nil || len(inv.Managed) != 2 || inv.Managed["editor"].Protected != "" || inv.Managed["libedit:amd64"].Pending {
		t.Fatal(inv, e)
	}
	next, e := m.beginInstall(ctx, &Report{Kind: "daily"}, []string{"--with-new-pkgs", "upgrade"}, []Package{{"editor", "2", "3"}, {"system-lib", "", "1"}})
	if e != nil || next["editor"].Version != "3" || next["system-lib"].Origin != "system" {
		t.Fatal(next, e)
	}
	next, e = m.beginInstall(ctx, &Report{Kind: "driver"}, []string{"install", "intel-microcode"}, []Package{{"intel-microcode", "", "4"}})
	if e != nil || next["intel-microcode"].Origin != "driver" {
		t.Fatal(next, e)
	}
	if e = secure.Save(m.file(packageFile), map[string]any{"bad": true}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.managedPackages(); !errors.Is(e, errInventory) {
		t.Fatal(e)
	}
}

func TestExactPackageRemoval(t *testing.T) {
	for _, tc := range []string{"ok", "unknown", "hold", "essential", "protected", "priority", "changed", "busy", "baseline", "dependency", "wrongOwner", "stopped", "failed", "missing", "versionDrift", "replay", "duplicate"} {
		t.Run(tc, func(t *testing.T) {
			m := harness(t)
			ctx := t.Context()
			record := ManagedPackage{Installed: time.Now(), Version: "1", Origin: "direct"}
			if tc == "versionDrift" {
				record.Version = "3"
			}
			if tc != "unknown" {
				if e := secure.Save(m.file(packageFile), managedPackages{"editor": record}); e != nil {
					t.Fatal(e)
				}
			}
			if tc == "baseline" {
				if e := publicFile(m.path(initialPackages), []byte("editor\t0.9\n")); e != nil {
					t.Fatal(e)
				}
			}
			ver := "1"
			var preview, removed int
			var applied bool
			prev := m.run
			m.run = func(ctx context.Context, d time.Duration, r io.Reader, cmd string, args ...string) (string, error) {
				switch cmd {
				case aptGet, aptCache:
					t.Fatal("removal must not contact apt")
				case "/usr/bin/dpkg-query":
					if slices.Contains(args, packageFlags) {
						f := []string{"editor", "installed", ver, "install", "no", "no", "optional", "END"}
						switch tc {
						case "hold":
							f[3] = "hold"
						case "essential":
							f[4] = "yes"
						case "protected":
							f[5] = "yes"
						case "priority":
							f[6] = "important"
						case "missing":
							return "", nil
						case "duplicate":
							return strings.Join(f, "\t") + "\n" + strings.Join(f, "\t"), nil
						}
						return strings.Join(f, "\t"), nil
					}
					if removed == 1 && tc != "failed" {
						return "dpkg\tinstalled\t1", nil
					}
					return "dpkg\tinstalled\t1\neditor\tinstalled\t" + ver, nil
				case dpkg:
					if !slices.Equal(args[len(args)-2:], []string{"--remove", "editor"}) || !strings.HasPrefix(args[len(args)-3], "--refuse-depends,") {
						t.Fatal(args)
					}
					if args[0] == "--no-act" {
						preview++
						if tc == "dependency" {
							return "", errors.New("required")
						}
						return "", nil
					}
					if !applied || len(args) != 3 {
						t.Fatal("unauthorized change", args)
					}
					removed++
					if tc == "failed" {
						return "", errors.New("script failure")
					}
					return "", nil
				}
				return prev(ctx, d, r, cmd, args...)
			}
			if e := m.report(Report{Count: 37, Snapshot: "hash", Status: "ok", BootID: bootID(), Reboot: true}); e != nil {
				t.Fatal(e)
			}
			req := Request{Action: "package-plan", Selection: Selection{Names: []string{"editor"}, Remove: true}, Owner: secure.Random(32)}
			if e := m.enqueue(req); e != nil {
				t.Fatal(e)
			}
			err := m.maintain(ctx, "manual")
			rep, e := m.currentReport(ctx)
			if e != nil || removed != 0 || rep.Count != 37 || rep.Snapshot != "hash" || !rep.Reboot {
				t.Fatal(rep, e)
			}
			if !slices.Contains([]string{"ok", "changed", "busy", "wrongOwner", "stopped", "failed", "replay"}, tc) {
				if err == nil || rep.Plan != nil || rep.Status != "error" {
					t.Fatal(rep, err)
				}
				return
			}
			if err != nil || rep.Plan == nil || preview != 1 || rep.Plan.Changes[0] != (Package{"editor", "1", ""}) {
				t.Fatal(rep, err)
			}
			if tc == "changed" {
				ver = "2"
			}
			if tc == "busy" {
				l, e := LockPackageUse(m.Dir, false)
				if e != nil {
					t.Fatal(e)
				}
				defer l.Close()
			}
			apply := Request{Action: "package-apply", Owner: req.Owner, PlanID: rep.Plan.ID}
			if tc == "wrongOwner" {
				apply.Owner = secure.Random(32)
			}
			err = m.enqueue(apply)
			if tc == "wrongOwner" {
				if err == nil {
					t.Fatal("owner")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc == "stopped" {
				status, e := m.currentReport(ctx)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = m.stopJob(ctx, status.ID); e != nil {
					t.Fatal(e)
				}
			}
			applied = true
			err = m.maintain(ctx, "manual")
			records, e := m.managedPackages()
			if e != nil {
				t.Fatal(e)
			}
			final, e := m.currentReport(ctx)
			if e != nil || final.Plan != nil || final.Operation != "remove" || final.Count != 37 {
				t.Fatal(final, e)
			}
			switch tc {
			case "ok", "replay":
				if err != nil || len(records) != 0 || preview != 2 || removed != 1 || final.Changed != 1 || final.Status != "ok" {
					t.Fatal(records, preview, removed, final, err)
				}
				if e := m.enqueue(apply); e == nil {
					t.Fatal("replay")
				}
			case "stopped":
				if err != nil || removed != 0 || final.Status != "stopped" {
					t.Fatal(err, removed, final)
				}
			default:
				if err == nil || len(records) != 1 || final.Status != "error" || tc != "failed" && removed != 0 {
					t.Fatal(records, removed, err)
				}
			}
		})
	}
}

func TestRemovalProtections(t *testing.T) {
	if (Selection{Names: []string{"editor"}, Upgrade: true, Remove: true}).valid() {
		t.Fatal("contradictory action")
	}
	for _, n := range []string{"dpkg", "linux-image-amd64", "openssh-server", "sudo", "systemd", "mdadm", "nftables", "firmware-realtek"} {
		if protectedPackage(n, "1", "", ManagedPackage{Version: "1", Origin: "direct"}, []string{"firmware-realtek"}) == "" {
			t.Error(n)
		}
	}
	m := harness(t)
	for _, tc := range []struct{ file, data, pkg string }{
		{"array-cache.json", `{"level":"zfs-mirror","stage":"offline"}`, "zfsutils-linux"},
		{"array-cache.json", "{", "zfs-dkms"},
		{"docker.json", `{"Managed":[{}]}`, "docker.io"},
		{"docker-libraries.json", `{"Active":"library-1"}`, "docker.io"},
		{"docker-libraries.json", `{"Removing":"library-1"}`, "containerd"},
		{"docker-libraries.json", "{", "skopeo"},
		{"vm-test.json", "{}", "qemu-system-x86"},
		{"vnet-test.json", "{}", "libvirt-daemon"},
		{"ups.json", `{"mode":"usb","usb":"0001:0001"}`, "nut-server"},
	} {
		if e := os.WriteFile(m.file(tc.file), []byte(tc.data), 0600); e != nil {
			t.Fatal(e)
		}
		if m.guardFeatures(t.Context(), []string{tc.pkg}) == nil {
			t.Error(tc)
		}
		if e := os.Remove(m.file(tc.file)); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(m.file("docker-libraries.json"), []byte(`{"Active":"","Libraries":[{"Pool":"blue"}]}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.guardFeatures(t.Context(), []string{"samba", "skopeo", "zfs-dkms", "nut-server"}); e != nil {
		t.Fatal(e)
	}
}
