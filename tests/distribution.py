"""Offline tests for release selection, publication checks and fork exports."""
from pathlib import Path
import hashlib
import os
import platform
import re
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
VERSION = subprocess.check_output([ROOT / "scripts/version.sh"], text=True).strip()
KIT = f"zslm-nas-{VERSION}-install-amd64.tar.gz"
SOURCE = f"zslm-nas-{VERSION}-source.tar.gz"
SETS = {"installer": [KIT], "source": [SOURCE], "full": [
    KIT, f"zslm-nas-{VERSION}-install-amd64.iso", f"zslm-nas-{VERSION}-disk-amd64.img.xz"]}


def call(*argv, ok=True, cwd=ROOT, env=None):
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, env=env)
    if ok != (result.returncode == 0):
        raise AssertionError(f"{argv}: exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout


class DistributionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.assets = self.path / "release"
        self.assets.mkdir()

    def create(self, mode):
        for name in SETS[mode]:
            (self.assets / name).write_text(name)
        call("./scripts/check-assets.sh", "--create", mode, VERSION, self.assets)

    def test_guide_links(self):
        # Local inline links and heading fragments used by this project's
        # manuals must still work without a Git checkout or network access.
        documents = [*ROOT.glob("*.md"), *(ROOT/"docs").rglob("*.md"),
                     ROOT/"website/README.md", ROOT/"cloud/README.md", ROOT/"tools/README.md"]
        for page in documents:
            for href in re.findall(r"\]\(([^)\n]+)\)", page.read_text()):
                if href.startswith(("https://", "http://", "mailto:")):
                    continue
                link, _, fragment = unquote(href).partition("#")
                target = (page.parent/link).resolve() if link else page
                self.assertTrue(target.is_relative_to(ROOT) and target.is_file(), (page.name, href))
                if fragment:
                    headings = re.findall(r"^#{1,6} (.+)$", target.read_text(), re.M)
                    ids = {re.sub(r"[^\w -]", "", title.lower()).strip().replace(" ", "-") for title in headings}
                    self.assertIn(fragment, ids, (page.name, href))

    def test_guide_examples(self):
        # Parse examples only. Never execute the privileged commands in a guide.
        for page in [*ROOT.glob("*.md"), *(ROOT/"docs").rglob("*.md"),
                     ROOT/"cloud/README.md", ROOT/"tools/README.md", ROOT/"website/README.md"]:
            block = None
            lines = []
            for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
                if not line.startswith("```"):
                    if block is not None:
                        lines.append(line)
                    continue
                if block is None:
                    block = line[3:].strip()
                    lines = []
                    continue
                self.assertEqual(line.strip(), "```", (page, number))
                if block in ("sh", "bash", "shell"):
                    result = subprocess.run(["bash", "-n"], input="\n".join(lines)+"\n",
                                            text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, (page, number, result.stderr))
                block = None
            self.assertIsNone(block, page)

    def test_server_kit_preflight(self):
        # Only the read-only branch. No privilege escalation, service
        # manager, accounts or real installation paths in this test.
        arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
        if platform.system() != "Linux" or not arch:
            self.skipTest("installer checks Linux amd64 and arm64 only")
        stage = self.assets
        version = call("./cloud/scripts/version.sh").strip()
        for f in ("install.sh", "uninstall.sh", "zslm-nas-server.service"):
            shutil.copy2(ROOT/"cloud/packaging"/f, stage/f)
        for f in ("GO-LICENSE", "LICENSE", "README.md", "zslm-nas-server"):
            (stage/f).write_text(f+"\n")
        (stage/"VERSION").write_text(version+" "+arch+"\n")
        def record():
            manifest = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n"
                               for f in sorted(stage.iterdir()) if f.name != "SHA256SUMS")
            (stage/"SHA256SUMS").write_text(manifest)
        record()
        self.assertIn(version, call(stage/"install.sh", "--check"))
        exe = stage/"zslm-nas-server"
        exe.write_text("changed\n")
        call(stage/"install.sh", "--check", ok=False)
        exe.unlink()
        exe.symlink_to("README.md")
        record()
        call(stage/"install.sh", "--check", ok=False)
        exe.unlink()
        exe.write_text("untouched binary placeholder\n")
        (stage/"VERSION").write_text(version+" "+("arm64" if arch=="amd64" else "amd64")+"\n")
        record()
        call(stage/"install.sh", "--check", ok=False)

    def test_relay_smoke_archive(self):
        # Never execute a fixture. Exercise only the reader that precedes startup.
        smoke = runpy.run_path(str(ROOT/"tools/lab/smoke-server.py"))
        version = call("./cloud/scripts/version.sh").strip()
        name = f"zslm-nas-server-{version}-linux-amd64"
        kit = self.path/(name+".tar.gz")
        stage = self.assets/name
        stage.mkdir()
        for f in smoke["FILES"]:
            (stage/f).write_text(f+"\n")
        (stage/"VERSION").write_text(version+" amd64\n")
        binary = stage/"zslm-nas-server"
        binary.write_bytes(b"\x7fELF\x02\x01"+bytes(12)+b"\x3e\x00")

        def record():
            (stage/"SHA256SUMS").write_text("".join(
                hashlib.sha256((stage/f).read_bytes()).hexdigest()+"  "+f+"\n" for f in smoke["FILES"]))

        def pack():
            with tarfile.open(kit, "w:gz") as archive:
                archive.add(stage, arcname=name)
            return hashlib.sha256(kit.read_bytes()).hexdigest()

        def unpack(digest):
            with tempfile.TemporaryDirectory(dir=self.path) as tmp:
                return smoke["unpack"](kit, digest, Path(tmp), version)

        record()
        self.assertEqual(unpack(pack()), "amd64")
        with self.assertRaises(SystemExit):
            unpack("0"*64)
        (stage/"LICENSE").write_text("wrong checksum")
        with self.assertRaises(SystemExit):
            unpack(pack())
        record()
        (stage/"foreign").symlink_to("LICENSE")
        with self.assertRaises(SystemExit):
            unpack(pack())
        (stage/"foreign").unlink()
        binary.write_bytes(b"\x7fELF\x02\x01"+bytes(12)+b"\xb7\x00")
        record()
        with self.assertRaises(SystemExit):
            unpack(pack())

    def test_publish(self):
        # No credentials or GitHub access. The mock handles all three commands.
        gh = self.path / "gh"
        gh.write_text("""#!/bin/sh
set -eu
case "$1:$2" in
    api:repos/example/fork/git/matching-refs/tags/*) echo "$REFS" ;;
    release:list) echo "$DRAFTS" ;;
    release:create) printf '%s\\n' "$@" >"$RECORDED" ;;
    *) exit 3 ;;
esac
""")
        gh.chmod(0o700)
        output = self.path / "args"
        env = dict(PATH=f"{self.path}:/usr/bin:/bin", GITHUB_REPOSITORY="example/fork",
                   GITHUB_SHA="a"*40, RECORDED=str(output), REFS="", DRAFTS="")
        tag = "v" + VERSION
        for mode, names in SETS.items():
            with self.subTest(mode):
                self.create(mode)
                cmd = ["./tools/ci/publish.sh", mode, self.assets]
                for publish in ("false", "true"):
                    call(*cmd, publish, env=env)
                    args = output.read_text().splitlines()
                    self.assertEqual(args[:5], ["release", "create", tag, "--repo", "example/fork"])
                    self.assertEqual("--draft" in args, publish == "false")
                    self.assertEqual(args[args.index("--target")+1], env["GITHUB_SHA"])
                    self.assertEqual(sorted(Path(a).name for a in args if a.startswith(str(self.assets)+"/")),
                                     sorted(names + ["SHA256SUMS"]))
                    output.unlink()
                metadata = call("./scripts/source.sh", "--build-info", env=env).strip()
                build = call("./scripts/version.sh", "--build", env=env).strip()
                self.assertRegex(build, r"^\d{8}\.\d{6}-[a-f0-9]{12}$")
                self.assertTrue(build.endswith(metadata.split(".")[-1][:12]))
                self.assertIn("<!-- zslm-nas-build=" + metadata + " -->", args)
                self.assertIn(build, args[args.index("--title")+1])
                self.assertNotIn("--prerelease", args)
                test_tag = f"{tag}-dev.{build}.{mode}"
                for publish in ("false", "true"):
                    call(*cmd, publish, "true", env={**env, "REFS": "refs/tags/" + tag})
                    args = output.read_text().splitlines()
                    self.assertEqual(args[2], test_tag)
                    self.assertIn("--prerelease", args)
                    self.assertIn("--latest=false", args)
                    self.assertEqual("--draft" in args, publish == "false")
                    self.assertIn("<!-- zslm-nas-build=" + metadata + " -->", args)
                    output.unlink()
                call(*cmd, "true", "true", env={**env, "DRAFTS": test_tag}, ok=False)
                call(*cmd, "true", "other", env=env, ok=False)
                self.assertFalse(output.exists())
                for var, value in (("REFS", "refs/tags/" + tag), ("DRAFTS", tag)):
                    call(*cmd, "true", env={**env, var: value}, ok=False)
                    self.assertFalse(output.exists())
                for file in self.assets.iterdir():
                    file.unlink()

        server_ver = call("./cloud/scripts/version.sh").strip()
        server_tag = "server-v" + server_ver
        names = [f"zslm-nas-server-{server_ver}-linux-{arch}.tar.gz" for arch in ("amd64", "arm64")]
        for name in names:
            (self.assets / name).write_text(name)
        call("./scripts/check-assets.sh", "--create", "server", server_ver, self.assets)
        cmd = ["./cloud/scripts/publish.sh", self.assets]
        for publish in ("false", "true"):
            call(*cmd, publish, env=env)
            args = output.read_text().splitlines()
            self.assertEqual(args[:5], ["release", "create", server_tag, "--repo", "example/fork"])
            self.assertEqual("--draft" in args, publish == "false")
            self.assertIn("--latest=false", args)
            self.assertEqual(args[args.index("--target")+1], env["GITHUB_SHA"])
            self.assertEqual(sorted(Path(a).name for a in args if a.startswith(str(self.assets)+"/")),
                             sorted(names + ["SHA256SUMS"]))
            output.unlink()
        for var, value in (("REFS", "refs/tags/" + server_tag), ("DRAFTS", server_tag)):
            call(*cmd, "true", env={**env, var: value}, ok=False)
            self.assertFalse(output.exists())
        (self.assets / names[0]).write_text("tampered")
        call(*cmd, "true", env=env, ok=False)
        self.assertFalse(output.exists())

    def test_single_download(self):
        verify = "./scripts/verify-download.sh"
        server_ver = call("./cloud/scripts/version.sh").strip()
        for name in (*SETS["full"], SOURCE, f"zslm-nas-{VERSION}-website.tar.gz",
                     f"zslm-nas-server-{server_ver}-linux-arm64.tar.gz", f"zslm-nas-server-{server_ver}-linux-amd64.tar.gz"):
            file = self.assets/name
            file.write_bytes(b"single local file")
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
            self.assertEqual(call(verify, "--sha256", digest.upper(), file), name+": OK\n")
            call(verify, "--sha256", "0"*64, file, ok=False)
            call(verify, "--sha256", digest[:20], file, ok=False)
        other = self.assets/"unrelated.sh"
        other.write_bytes(file.read_bytes())
        call(verify, "--sha256", digest, other, ok=False)
        file.unlink()
        file.symlink_to(other)
        call(verify, "--sha256", digest, file, ok=False)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH required for optional signatures")
    def test_signed_download(self):
        key = self.path/"temporary-key"
        call("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test-only", "-f", key)
        allowed = self.path/"allowed_signers"
        allowed.write_text("zslm-nas "+key.with_suffix(".pub").read_text())
        file = self.assets/SETS["full"][1]
        file.write_bytes(b"local test")
        sums = self.assets/"SHA256SUMS"
        row = hashlib.sha256(file.read_bytes()).hexdigest()+"  "
        check = ["./scripts/verify-download.sh", "--signers", allowed, file]

        def sign(content):
            sums.write_bytes(content)
            sums.with_suffix(".sig").unlink(missing_ok=True)
            call("ssh-keygen", "-Y", "sign", "-f", key, "-n", "zslm-nas.release.v1", sums)

        valid = (row+file.name+"\n").encode()
        others = (row+KIT+"\n").encode()
        sign(valid+others)
        self.assertIn(file.name+": OK", call(*check))
        file.write_bytes(b"altered")
        call(*check, ok=False)
        file.write_bytes(b"local test")
        sums.write_bytes(valid)
        call(*check, ok=False)
        for invalid in (valid+valid, others, valid+b"extra\n", valid[:-1]+b"\x00\n",
                        valid+(row+"../local-file\n").encode()):
            sign(invalid)
            call(*check, ok=False)

    def test_bad_assets(self):
        self.create("full")
        def verify(ok=False):
            call("./scripts/check-assets.sh", "--verify", "full", VERSION, self.assets, ok=ok)
        verify(True)
        extra = self.assets / ".extra"
        extra.touch()
        verify()
        extra.unlink()
        sums = self.assets / "SHA256SUMS"
        expected = sums.read_text()
        sums.write_text(expected.replace(KIT, "../" + KIT))
        verify()
        sums.write_text(expected)
        kit = self.assets / KIT
        kit.write_text("corrupt")
        verify()
        kit.unlink()
        verify()
        link = self.path / "other"
        link.write_text(KIT)
        kit.symlink_to(link)
        verify()
        kit.unlink()
        with kit.open("wb") as f:
            f.truncate(2**31)
        verify()

    def test_acceptance_selection(self):
        output = self.path/"test-run"
        sha = "d"*64
        base = ["python3", "-I", "tools/lab/acceptance.py", "local.img.xz", sha, output, "--dry-run"]
        cases = call(*base, "--iso", "local.iso", sha, "--sharing-mirror", "sharing", "--zfs-mirror", "zfs",
                     "--infrastructure-mirror", "infrastructure", "--containers-mirror", "docker", "--probe", "test.iso", sha,
                     "--program", "new.tar.gz", sha, "--sparse-lab", "--deb", "nas.deb", sha, "--autotask", "auto.tar.gz", "--relay", "server.tar.gz", sha).split()[1:]
        self.assertEqual(len(cases), len(set(cases)))
        script = runpy.run_path(str(ROOT/"tools/lab/acceptance.py"))
        self.assertEqual(set(cases), set(script["CASES"]))
        self.assertEqual(script["SYSTEM"]["fault"], [])
        self.assertIn("--member", script["MEDIA"]["member"])
        self.assertIn("--partition-member", script["MEDIA"]["partition"])
        for name in ("interfaces", "firewall", "applications", "privacy", "missing"):
            self.assertEqual(script["SYSTEM"][name], ["--"+name])
        for level in ("5", "6", "10"):
            self.assertEqual(script["SYSTEM"]["raid"+level], ["--initial-sync", level])
        self.assertEqual(call(*base).split()[1:], script["DEFAULT"])
        self.assertEqual(call(*base, "--only", "sftp", "accounts").strip(), "Tests: sftp accounts")
        for args in (["program"], ["autotask"], ["nested"], ["member"], ["link"], ["ups"], ["sharing"], ["components"], ["packages"], ["relay"], ["lifecycle"], ["raid1", "raid1"], ["other"]):
            call(*base, "--only", *args, ok=False)
        call(*base, "--iso", "media.iso", "bad checksum", ok=False)
        self.assertFalse(output.exists())

    def test_guest_arguments(self):
        # Record flags, never start QEMU or access a real device here.
        qemu = self.path / "qemu-system-x86_64"
        args = self.path / "argv"
        qemu.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >"$RECORDED"\n')
        qemu.chmod(0o700)
        env = dict(PATH=f"{self.path}:/usr/bin:/bin", RECORDED=str(args),
                   ZSLMNAS_VM_DISPLAY="none", ZSLMNAS_VM_BUS="nvme", ZSLMNAS_VM_DATA="2",
                   ZSLMNAS_VM_PORT="19443", ZSLMNAS_VM_SSH="12222", ZSLMNAS_VM_TCG="1")
        # The console path checks the outer digest before extracting a
        # member or bringing up a test VM.
        package = self.path / KIT
        package.write_bytes(b"bad kit")
        call("./tools/lab/smoke-debian.sh", package, "0"*64, self.assets, env=env, ok=False)
        self.assertFalse(args.exists())
        iso = self.path / "checked.iso"
        iso.write_bytes(b"argument test only")
        vm = self.path / "vm"
        cmd = ["./scripts/qemu.sh", "install", vm, iso]
        call(*cmd, env=env)
        before = args.read_text()
        self.assertEqual((vm/"disk.img").stat().st_size, 24*2**30)
        self.assertNotIn("-:17080", before)
        trial = self.path/"trial"
        for size in ("0", "15", "129", "0x10", "1G", "48.1"):
            call("./scripts/qemu.sh", "install", trial, iso, env=dict(env, ZSLMNAS_VM_OS_GIB=size), ok=False)
            self.assertFalse(trial.exists())
        call("./scripts/qemu.sh", "install", trial, iso,
             env=dict(env, ZSLMNAS_VM_OS_GIB="48", ZSLMNAS_VM_TRIAL_HTTP="1"))
        self.assertEqual((trial/"disk.img").stat().st_size, 48*2**30)
        self.assertIn("hostfwd=tcp:127.0.0.1:26680-:17080", args.read_text())
        self.assertIn("hostfwd=tcp:127.0.0.1:19443-:443", before)
        self.assertIn("hostfwd=tcp:127.0.0.1:12222-:22", before)
        self.assertIn("restrict=on", before)
        self.assertIn(f"file={iso},format=raw,readonly=on", before)
        self.assertIn("nvme,drive=os", before)
        self.assertIn("name=opt/org.seabios/pci64,string=off", before)
        self.assertNotIn("file=/dev/", before)
        self.assertNotIn("-virtfs", before)
        self.assertEqual(vm.stat().st_mode & 0o777, 0o700)
        self.assertEqual((vm/"data2.img").stat().st_size, 20*2**30)
        call(*cmd, env=env, ok=False)
        boot = ["./scripts/qemu.sh", "boot", vm]
        call(*boot, env=env)
        self.assertNotIn(str(iso), args.read_text())
        self.assertIn("nvme,drive=os", args.read_text())
        call(*boot, env=dict(env, ZSLMNAS_VM_MISSING="2"))
        self.assertNotIn("drive=d2,", args.read_text())
        self.assertIn("drive=d1,", args.read_text())
        self.assertEqual((vm/"data2.img").stat().st_size, 20*2**30)
        for bad in ("-1", "3", "02", "1+1", "all"):
            call(*boot, env=dict(env, ZSLMNAS_VM_MISSING=bad), ok=False)
        (vm/"data1.img").unlink()
        (vm/"data1.img").symlink_to(iso)
        call(*boot, env=env, ok=False)
        self.assertEqual(iso.read_bytes(), b"argument test only")
        many = self.path / "many"
        multi = ["./scripts/qemu.sh", "install", many, iso]
        for count in ("11", "-1", "08", "1+1"):
            call(*multi, env=dict(env, ZSLMNAS_VM_DATA=count), ok=False)
        call(*multi, env=dict(env, ZSLMNAS_VM_DATA="10"))
        call("./scripts/qemu.sh", "boot", many, env=env)
        self.assertIn("drive=d10,serial=ZSLMNAS-DATA-10", args.read_text())
        firmware = self.path / "firmware"
        firmware.mkdir()
        efi = self.path / "efi"
        uenv = dict(env, ZSLMNAS_OVMF_DIR=str(firmware), ZSLMNAS_VM_FIRMWARE="uefi")
        call("./scripts/qemu.sh", "usb", efi, iso, env=uenv, ok=False)
        self.assertFalse(efi.exists())
        (firmware/"OVMF_VARS_4M.fd").write_bytes(b"test variables")
        (firmware/"OVMF_CODE_4M.fd").write_bytes(b"test code")
        call("./scripts/qemu.sh", "usb", efi, iso, env=uenv)
        self.assertIn(f"readonly=on,file={firmware}/OVMF_CODE_4M.fd", args.read_text())
        self.assertEqual((efi/"vars.fd").read_bytes(), b"test variables")
        call("./scripts/qemu.sh", "boot", efi, env=uenv)
        self.assertNotIn(str(iso), args.read_text())
        second = self.path / "scsi"
        call("./scripts/qemu.sh", "install", second, iso, env=dict(env, ZSLMNAS_VM_BUS="scsi"))
        call("./scripts/qemu.sh", "boot", second, env=env)
        bus = args.read_text()
        self.assertLess(bus.index("virtio-scsi-pci,id=scsi0"), bus.index("scsi-hd,bus=scsi0.0"))
        self.assertIn("lun=0,drive=os,serial=ZSLMNAS-QEMU-01", bus)
        self.assertNotIn(str(iso), bus)

    def test_current_user_guide(self):
        manual = (ROOT/"docs/USER-GUIDE.md").read_text()
        self.assertNotRegex(manual, "光影放映室|下载中心|下载任务|观察员")
        for section in ("应用商店", "Docker", "7z", "系统设置 → 共享协议", "通过网页安装虚拟机", "虚拟网络", "个人目录", "用量与配额", "日志中心"):
            self.assertIn(section, manual)

    def test_fork_website(self):
        site = self.path / "site"
        call("./scripts/build-site.sh", site, "ExampleOrg/my-nas")
        call("./scripts/build-site.sh", site, "ExampleOrg/my-nas", ok=False)
        call("./scripts/build-site.sh", self.path / "bad", 'owner/repo" onclick="1', ok=False)
        for page in ("index.html", "install.html", "cloud.html"):
            html = (site / page).read_text()
            self.assertNotRegex(html, r"@[A-Z_]+@|AliceSync/zslm-nas|下载中心|assets/store\.png")
            if page == "index.html":
                for shot in ("app-data", "pool-quotas", "packages", "replace-preview", "sharing", "homes", "events", "hardware", "progress", "firewall",
                             "network", "ups", "transfers", "storage-tools", "night", "shortcuts", "directory-access", "permission-pages", "tool-pages", "directory-pages",
                             "routes", "memory", "updates", "shop", "docker", "file-jobs", "addon-catalog",
                             "trash", "web-ssh", "addon-install", "autotask", "autotask-night"):
                    self.assertIn(f'data-img="{shot}"', html)
            self.assertIn("https://github.com/ExampleOrg/my-nas/releases", html)
            for name in re.findall(r'data-img="([^"]+)"', html):
                self.assertRegex(name, "^[a-z0-9-]+$")
                self.assertTrue((site/"assets"/(name+".png")).is_file(), name)
            for path in re.findall(r'(?:src|href)="([^"]+)"', html):
                if path.startswith(("https://", "#")):
                    continue
                self.assertTrue((site / path.split("#")[0]).is_file(), path)
        self.assertFalse(any(p.suffix in (".iso", ".xz", ".deb", ".gz") for p in site.rglob("*")))

    def test_site_archive(self):
        repo = "ExampleOrg/my-nas"
        site, upload = self.path / "site", self.path / "upload"
        call("./scripts/build-site.sh", site, repo)
        call("./scripts/pack-site.sh", upload, repo)
        call("./scripts/pack-site.sh", upload, repo, ok=False)
        call("sha256sum", "--strict", "-c", "SHA256SUMS", cwd=upload)
        expected = {f"website/{file.relative_to(site)}": file.read_bytes()
                    for file in site.rglob("*") if file.is_file()}
        with tarfile.open(upload / f"zslm-nas-{VERSION}-website.tar.gz") as archive:
            for item in archive:
                if item.isdir():
                    self.assertIn(item.name, ("website", "website/assets"))
                else:
                    self.assertTrue(item.isfile())
                    self.assertEqual(archive.extractfile(item).read(), expected.pop(item.name))
        self.assertFalse(expected)

    @unittest.skipUnless(shutil.which("git"), "needs local Git")
    def test_git_export_boundary(self):
        # Use a private, empty Git index. No credentials, network or remote.
        source = self.path / "tree"
        env = {key: val for key, val in os.environ.items() if not key.startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        call("git", "init", "-q", source, env=env)
        for folder in ("cmd/installer", "internal/version", "gnapp", "examples", "docs", "scripts", "tools/lab", "cloud",
                       "tests", "installer/initramfs", ".github/workflows", "packaging", "website"):
            (source / folder).mkdir(parents=True, exist_ok=True)
        for item in ("scripts/version.sh", "scripts/source.sh", "scripts/offline.sh", "internal/version/version.go"):
            shutil.copy2(ROOT / item, source / item)
        for item in (".gitignore", "go.mod", "README.md", "LICENSE", "CONTRIBUTING.md", "SECURITY.md",
                     ".github/workflows/release.yml", ".github/workflows/cloud-release.yml", "installer/start", "installer/initramfs/zslmnas",
                     "packaging/control", "packaging/preinst", "packaging/postinst", "packaging/prerm",
                     "packaging/postrm", "packaging/GO-LICENSE", "cmd/installer/spare.network", "docs/user.md"):
            (source / item).touch()
        call("git", "add", "--all", env=env, cwd=source)
        (source / "docs/local.md").write_text("private notes")
        (source / "tests/scratch.mjs").write_text("private test script")
        (source / "docs/personal.png").write_bytes(b"private image")
        call("./scripts/source.sh", self.assets, cwd=source, env=env)
        with tarfile.open(self.assets / SOURCE) as archive:
            paths = {entry.name.split("/", 1)[1] for entry in archive}
        registered = call("git", "ls-files", env=env, cwd=source).splitlines()
        self.assertEqual(paths, set(registered) | {'BUILD-INFO'})
        # A candidate build must use the exact same files as the source kit.
        check = """. ./scripts/offline.sh
release_tree "$1"
test -f docs/user.md && ! test -e docs/local.md && ! test -e tests/scratch.mjs &&
! test -e docs/personal.png && ! test -d .git
"""
        call("sh", "-eu", "-c", check, "snapshot", self.assets, cwd=source, env=env)
        checkout = self.assets / "checkout" / SOURCE.removesuffix(".tar.gz")
        for empty in ("gnapp","examples","tools/lab","cloud","website","tests"):
            (checkout/empty).mkdir(parents=True, exist_ok=True)
        first = call("./scripts/source.sh", "--build-info", env=env, cwd=source)
        self.assertEqual(first, call("./scripts/source.sh", "--build-info", cwd=checkout, env=env))
        self.assertNotIn("private", first)
        (checkout / "go.mod").write_text("changed implementation")
        self.assertNotEqual(first, call("./scripts/source.sh", "--build-info", cwd=checkout, env=env))
        call("./scripts/source.sh", "--build-info", env=dict(env, ZSLMNAS_BUILD_EPOCH="invalid"), cwd=source, ok=False)
        (source / "docs/user.md").unlink()
        call("./scripts/source.sh", self.path / "bad-export", cwd=source, env=env, ok=False)

    def test_source_export(self):
        target = self.path / "source"
        call("./scripts/dist.sh", "source", target)
        call("./scripts/dist.sh", "source", target, ok=False)
        call("./scripts/check-assets.sh", "--verify", "source", VERSION, target)
        prefix = SOURCE.removesuffix(".tar.gz") + "/"
        with tarfile.open(target / SOURCE) as archive:
            members = set()
            for entry in archive:
                self.assertTrue(entry.isfile() and entry.name.startswith(prefix))
                name = entry.name[len(prefix):]
                self.assertTrue(name and not name.startswith("/") and ".." not in Path(name).parts)
                self.assertNotIn(name, members)
                members.add(name)
                self.assertNotRegex(name, r"^(\.git/|dist/|lab/)|\.(key|pem|deb|img|iso|env)$")
                if name == "BUILD-INFO":
                    stamp = archive.extractfile(entry).read().decode()
                    self.assertEqual(stamp, call("./scripts/source.sh", "--build-info"))
                    self.assertRegex(stamp, r"^[0-9]{1,10}\.(?:local|[0-9a-f]{40,64}(?:-dirty)?)\.[0-9a-f]{64}\n$")
                    continue
                if os.access(ROOT / name, os.X_OK):
                    self.assertTrue(entry.mode & 0o100, name)
                self.assertEqual(hashlib.sha256(archive.extractfile(entry).read()).digest(),
                                 hashlib.sha256((ROOT / name).read_bytes()).digest(), name)
        for name in (".github/workflows/release.yml", ".github/workflows/cloud-release.yml",
                     "cloud/scripts/build.sh", "cloud/scripts/publish.sh", "cloud/scripts/version.sh",
                     "cloud/packaging/install.sh", "cloud/packaging/uninstall.sh", "cloud/packaging/zslm-nas-server.service",
                     "cloud/cmd/zslm-nas-server/main.go", "cloud/server/ui/admin.js", "cloud/server/ui/portal.html",
                     "cloud/server/web_test.go", "cloud/cmd/zslm-nas-server/main_test.go", "cloud/protocol/protocol_test.go",
                     "docs/SHARING.md", "docs/CORE-PLAN.md", "docs/CONSOLE.md", "internal/web/static/logs.js",
                     "docs/PLAN-0.8.md", "docs/images/install-member.png", "docs/images/storage-tools.png",
                     "docs/DEFERRED.md", "docs/PLAN-0.9-CONTINUED.md", "docs/PLAN-0.9-STORAGE.md",
                     "docs/images/packages.png", "docs/images/docker-storage.png", "docs/images/app-bindings.png", "docs/images/app-data.png", "docs/images/pool-quotas.png",
                     "docs/images/directory-pages.png", "docs/images/permission-pages.png", "docs/images/tool-pages.png",
                     "docs/images/replace-preview.png", "docs/images/replace-ready.png", "docs/images/install-confirm.png",
                     "docs/images/addon-install.png", "docs/images/addon-active.png",
                     "cmd/gnapp/v2.go", "gnapp/v2/package.go", "gnapp/v2/runtime.go", "examples/notebook/main.go",
                     "examples/notebook/app.json", "internal/shop/runtime.go", "internal/shop/config.go",
                     "internal/host/system_partition.go", "internal/host/swap.go", "internal/appliance/space.go",
                     "internal/host/firewall_rules.go", "internal/netcfg/routes.go", "internal/netcfg/app.go",
                     "internal/web/static/file-jobs.js", "internal/web/static/memory.js", "internal/web/static/docker.js",
                     "internal/web/static/grants.js", "internal/web/static/shop.js", "internal/web/static/firewall.js",
                     "internal/web/shop_event.go", "internal/vault/unpack.go", "internal/vault/homes.go",
                     "internal/addon/gate.go", "internal/addon/private.go", "internal/docker/worker.go", "internal/docker/pull.go",
                     "tools/lab/guestcheck/reserved.go", "tools/lab/payload/main.go", "tools/lab/registry/main.go",
                     "tools/lab/taskproxy/main.go", "packaging/zslm-nas-pull.service",
                     "docs/PLAN-0.9.md", "docs/AUTOTASK.md", "tools/lab/review-autotask.py", "internal/addon/catalog.go",
                     "tools/lab/autotask-view.mjs", "tools/lab/autotask_lab.py", "internal/web/autotask-skin.css",
                     "internal/web/autotask-bridge.js", "packaging/zslm-nas-autotask.service", "internal/web/shortcuts.go",
                     "docs/images/firewall.png", "docs/images/network.png", "docs/images/ups.png", "docs/images/transfers.png",
                     "internal/ups/protocol.go", "internal/host/ups.go", "internal/host/interfaces.go", "internal/host/firewall.go",
                     "internal/host/reclaim.go", "internal/host/vm_links.go", "internal/host/vm_subnets.go", "internal/host/vm_devices.go",
                     "internal/web/drain.go", "internal/web/activity.go", "internal/web/static/transfers.js", "internal/web/static/controls.js",
                     "internal/web/static/vm-networks.js", "internal/web/static/ups.js", "packaging/zslm-nas-ups.service",
                     "tools/lab/application_lab.py", "tools/lab/system_controls.py", "tools/lab/ups_lab.py", "tools/lab/run-disks.sh",
                     "tools/lab/md_fixture.py", "tools/lab/signed_main.sh", "tools/lab/linkprobe/main.go", "tools/lab/make-network-probe.sh",
                     "docs/images/sharing.png", "docs/images/homes.png", "docs/images/events.png",
                     "docs/images/progress.png", "docs/images/hardware.png", "docs/images/storage-recovery.png", "internal/web/prototype.go",
                     "internal/host/export_mounts.go", "internal/host/hardware.go", "internal/host/discover.go",
                     "internal/host/vm_network.go", "internal/host/vm_network_test.go", "docs/images/console-login.png",
                     "internal/appliance/progress.go", "internal/vault/quota.go", "internal/model/share.go",
                     "internal/sharing/config.go", "internal/web/shares.go", "internal/web/static/shares.js",
                     "packaging/zslm-nas-smb.service", "packaging/zslm-nas-ftp.service", "packaging/zslm-nas-nfs.service",
                     "tools/lab/acceptance.py", "tools/lab/program_lab.py", "tools/lab/program-view.mjs", "tools/lab/components_lab.py", "tools/lab/privacy_lab.py", "tools/lab/nested.py", "tools/lab/nested-view.mjs",
                     "cmd/installer/spare.network", "internal/web/static/folder-access.js", "internal/web/static/shortcuts.js",
                     "internal/web/folder_access.go", "internal/model/folders.go", "internal/ports/bindings.go",
                     "tools/lab/sharing_lab.py", "tools/lab/hardware.py", "tools/lab/browser-test.sh",
                     "tools/lab/browser-session.mjs", "tools/lab/maintenance-view.mjs", "tools/lab/storage-view.mjs", "internal/appliance/activity.go",
                     "docs/CLOUD.md", "docs/NETWORK.md", "docs/images/cloud-server.png", "website/cloud.html",
                     "tests/relay.mjs", "tools/lab/relay/main.go", "tools/lab/cloudcheck/main.go", "tools/lab/smoke-cloud.py",
                     "scripts/dist.sh", "scripts/verify-download.sh", "website/index.html",
                     "tools/debian-mirror.py", "tools/lab/monitor.py", "tools/lab/smoke-host.mjs",
                     "tools/lab/smoke-iso.py", "tools/lab/smoke-storage.py", "tools/lab/web_maintenance.py", "tools/lab/signed_app.py",
                     "tools/lab/account_lab.py", "tools/lab/smoke-server.py",
                     "tools/lab/availability.py", "tools/lab/sftp_lab.py", "packaging/sftp.conf",
                     "packaging/zslm-nas-display.service", "packaging/zslm-nas-sftp.service", "packaging/libvirt-guests.conf",
                     "internal/web/static/shares.js", "internal/web/sftp_files.go",
                     "internal/web/static/theme.js", "internal/web/static/reboot.js", "internal/web/static/protection.js",
                     "internal/secure/webtls.go", "internal/host/standby.go", "internal/host/maintenance.go",
                     "internal/appliance/names.go", "internal/sftp/wire.go", "cmd/zslm-nas/peers.go",
                     "internal/transfer/worker.go", "packaging/zslm-nas-fetch.service", "tools/lab/framecheck/main.go",
                     "tests/totp.mjs", "tools/lab/check-otp.py", "tools/lab/otpcheck/main.go",
                     "internal/otpqr/encode.go", "internal/otpqr/encode_test.go",
                     "tools/lab/smoke-debian.sh", "tools/lab/guest-debian.sh",
                     "tools/lab/verify-images.sh", "tools/lab/verify-rebuild.sh", "scripts/pack-site.sh", "installer/start",
                     "internal/version/version.go", "BUILD-INFO", "LICENSE", "tests/distribution.py"):
            self.assertIn(name, members)


if __name__ == "__main__":
    unittest.main()
