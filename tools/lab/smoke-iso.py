#!/usr/bin/env python3
"""Install a verified ISO only inside a new disposable scripts/qemu.sh VM.

No target path, existing VM, QMP endpoint or network address can be supplied.
Compare the framebuffer to previews made from this same release's sources.
"""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
MONITOR = ROOT / "tools/lab/monitor.py"
DISKS = {"virtio": "vda", "scsi": "sda", "sata": "sda", "nvme": "nvme0n1"}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def verify_installed(disk, certificate, system_gib):
    """Read only the powered-off lab disk, without mounting it or reading private keys."""
    require(disk.is_file() and not disk.is_symlink() and disk.stat().st_nlink == 1
            and disk.stat().st_size == 24 * 2**30, "unexpected installed disk")
    env = dict(os.environ, LC_ALL="C", PATH=os.environ["PATH"]+":/usr/sbin:/sbin")
    table = json.loads(subprocess.check_output(["sfdisk", "--json", "disk.img"], cwd=disk.parent,
                                                env=env, timeout=30))["partitiontable"]
    parts = table["partitions"]
    require(table["label"] == "gpt" and table["sectorsize"] == 512 and len(parts) == (4 if system_gib else 3)
            and parts[2]["type"].upper() == "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            "unexpected installed GPT")
    image = "disk.img?offset="+str(int(parts[2]["start"])*512)

    def inspect(cmd):
        result = subprocess.run(["debugfs", "-R", cmd, image], cwd=disk.parent, env=env, text=True,
                                capture_output=True, timeout=30, check=True)
        require(result.stderr.startswith("debugfs ") and len(result.stderr.splitlines()) == 1,
                "cannot inspect installed file metadata: "+cmd)
        return result.stdout

    if system_gib:
        require(parts[2]["size"] * 512 == system_gib * 2**30 and parts[3]["size"] * 512 >= 2**30
                and parts[3]["name"] == "ZSLMNAS_DATA" and
                parts[3]["uuid"].lower() == inspect("cat /etc/zslm-nas/data-partition").strip(),
                "reserved data partition identity or geometry mismatch")
        require(parts[3]["type"].upper() == parts[2]["type"].upper()
                and parts[2]["start"] + parts[2]["size"] == parts[3]["start"]
                and parts[3]["start"] + parts[3]["size"] <= table["lastlba"] + 1
                and len({p["uuid"] for p in parts}) == len(parts), "unexpected data partition boundaries")
        # Probe only the data partition in this disposable, powered-off file.
        # Detect filesystems, RAID or swap without writing to the guest disk.
        probe = subprocess.run(["blkid", "-p", "-O", str(parts[3]["start"] * 512),
                                "-S", str(parts[3]["size"] * 512), "disk.img"],
                               env=env, cwd=disk.parent, capture_output=True, timeout=30)
        require(probe.returncode == 2 and not probe.stdout and not probe.stderr,
                "reserved data partition is not blank or could not be checked")
        print(f"OK {system_gib} GiB system partition and blank data partition, verified PARTUUID")
    users = {}
    expected = {"zslm-nas", "zslm-nas-net", "zslm-nas-link", "zslm-nas-sftp", "zslm-nas-sftp-key",
                "zslm-nas-autotask", "zslm-nas-pull", "gn-index", "gn-dedup", "gn-verify"}
    for line in inspect("cat /etc/passwd").splitlines():
        name, _, uid, gid, *_ = line.split(":")
        require(name != "zslm-nas-fetch", "unexpected retired service identity")
        if name in expected:
            users[name] = int(uid), int(gid)
    require(set(users) == expected and len({uid for uid, _ in users.values()}) == len(expected) and
            all(uid > 0 and gid > 0 for uid, gid in users.values()), "invalid service accounts")

    def private(path, owner, directory=True):
        raw = inspect("stat "+path)
        mode = re.search(r"Type:\s+(\w+)\s+Mode:\s+([0-7]+)", raw)
        ids = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", raw)
        want = ("directory", 0o700) if directory else ("regular", 0o600)
        require(mode and ids and (mode[1], int(mode[2], 8)) == want
                and (int(ids[1]), int(ids[2])) == owner and "system.posix_acl_" not in raw,
                "unexpected ownership, permissions or ACL: "+path)

    require("local" not in inspect("ls -p /srv/zslm-nas"), "unexpected implicit system pool")
    private("/var/lib/zslm-nas", users["zslm-nas"])
    private("/var/lib/zslm-nas-link", users["zslm-nas-link"])
    private("/var/lib/zslm-nas-agent", (0, 0))
    private("/var/lib/zslm-nas/key.pem", users["zslm-nas"], False)
    private("/etc/ssh/ssh_host_ed25519_key", (0, 0), False)
    require(ssl.PEM_cert_to_DER_cert(inspect("cat /var/lib/zslm-nas/cert.pem")) ==
            ssl.PEM_cert_to_DER_cert(certificate), "served certificate does not match installed identity")
    # SquashFS skips POSIX ACLs. Debian's systemd-tmpfiles reinstates the
    # journal permissions on boot, separately from NAS directory grants.
    journal = inspect("ea_list /var/log/journal")
    require("system.posix_acl_access" in journal and "system.posix_acl_default" in journal,
            "missing Debian journal ACLs after first boot")
    print("OK offline service and data permissions, key modes, HTTPS identity and journal ACLs")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso", type=Path)
    p.add_argument("sha256", help="independently verified ISO SHA-256")
    boot = p.add_mutually_exclusive_group()
    boot.add_argument("--uefi-usb", action="store_true", help="UEFI USB instead of BIOS CD")
    boot.add_argument("--uefi-cd", action="store_true", help="UEFI CD instead of BIOS CD")
    p.add_argument("--bus", choices=DISKS, default="virtio")
    member = p.add_mutually_exclusive_group()
    member.add_argument("--member", action="store_const", const="1", help="create a synthetic inactive whole-disk MD member")
    member.add_argument("--partition-member", dest="member", action="store_const", const="partition",
                        help="create a synthetic inactive MD member on partition 2")
    p.add_argument("--system-gib", type=int, choices=range(16, 23), help="leave a blank partition on the 24 GiB test disk")
    p.add_argument("--finish", choices=("reboot", "off"), default="reboot")
    p.add_argument("--reference", type=Path, help="trusted installer --preview directory from the same build")
    p.add_argument("--screenshots", type=Path, help="new output directory for evidence")
    args = p.parse_args()
    require(os.geteuid() != 0 and not args.iso.is_symlink() and args.iso.is_file() and
            args.iso.suffix == ".iso" and re.fullmatch("[0-9a-f]{64}", args.sha256),
            "run unprivileged with a verified local ISO and SHA-256")
    iso = args.iso.resolve(strict=True)
    with iso.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == args.sha256, "ISO checksum mismatch")
    if args.screenshots:
        args.screenshots.mkdir(mode=0o700)
    version = subprocess.check_output([ROOT/"scripts/version.sh"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="zslm-nas-smoke-") as tmp:
        lab = Path(tmp)
        vm = lab/"vm"
        refs = args.reference
        if refs is None:
            refs = lab/"reference"
            subprocess.run([ROOT/"scripts/build-installer.sh", lab/"ui"], check=True)
            subprocess.run([lab/"ui/installer", "--preview", refs], check=True)
        require(all((refs/(stage+".png")).is_file() for stage in
                    ("welcome", "network", "disk", "confirm", "finish", "failure")), "missing installer reference")
        if args.member:
            require((refs/"member.png").is_file(), "missing member warning reference")
        subprocess.run(["sh", "-ec", '. ./scripts/offline.sh; go build -trimpath -o "$1" ./tools/lab/framecheck',
                        "framecheck", lab/"framecheck"], check=True, cwd=ROOT)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = dict(os.environ, PATH=os.environ["PATH"]+":/usr/sbin:/sbin",
                   ZSLMNAS_VM_PORT=str(port), ZSLMNAS_VM_SSH="", ZSLMNAS_VM_DISPLAY="none",
                   ZSLMNAS_VM_DATA="0", ZSLMNAS_VM_BUS=args.bus, ZSLMNAS_VM_MD_FIXTURE=args.member or "0",
                   ZSLMNAS_VM_FIRMWARE="uefi" if args.uefi_usb or args.uefi_cd else "bios")

        @contextlib.contextmanager
        def launch(mode):
            cmd = [ROOT/"scripts/qemu.sh", mode, vm]
            if mode != "boot":
                cmd.append(iso)
            proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL)
            try:
                yield proc
                require(proc.wait(timeout=120) == 0, "QEMU failed")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()

        def monitor(*command):
            subprocess.run([sys.executable, "-I", MONITOR, vm, *command], check=True,
                           timeout=115 if command[0] == "finish" else 30, stdout=subprocess.DEVNULL)

        def capture(name):
            path = vm/"screen.png"
            path.unlink(missing_ok=True)
            monitor("shot", path.name)
            if args.screenshots:
                shutil.copyfile(path, args.screenshots/(name+".png"))
            return path

        def expect(stage, timeout):
            stop = time.monotonic() + timeout
            while time.monotonic() < stop:
                require(proc.poll() is None, "QEMU exited before "+stage)
                time.sleep(2 if stage != "finish" else 4)
                if not (vm/"qmp.sock").is_socket():
                    continue
                frame = capture(stage)
                state = subprocess.check_output([lab/"framecheck", frame, refs, stage],
                                                text=True, timeout=12).strip()
                require(state != "failure", "installer reported failure")
                if state != "ready":
                    continue
                print("OK", stage, flush=True)
                return
            raise SystemExit("installer did not reach "+stage)

        with launch("usb" if args.uefi_usb else "install") as proc:
            expect("welcome", 360)
            monitor("key", "ret")
            expect("network", 90)
            monitor("key", "ret")
            target = vm/"disk.img"

            def pristine():
                require(target.is_file() and not target.is_symlink() and target.stat().st_nlink == 1 and
                        target.stat().st_size == 24 * 2**30 and (vm/"storage").read_text().strip() == args.bus+" 0",
                        "unexpected VM storage")
                if args.member:
                    offset = ["-O", "1048576"] if args.member == "partition" else []
                    kind = subprocess.check_output(["blkid", "-p", *offset, "-s", "TYPE", "-o", "value", "disk.img"],
                                                   text=True, timeout=15, cwd=vm, env=env)
                    require(kind.strip() == "linux_raid_member", "expected an untouched inactive member")
                else:
                    require(target.stat().st_blocks == 0, "expected a blank disk")

            if args.member:
                expect("protected", 90)
                pristine()
                monitor("key", "ret")
                expect("disk", 45)
                monitor("key", "ret", "ret")
                expect("member", 45)
                # Enter defaults to Back. Enter again disables the override.
                monitor("key", "ret", "ret")
                expect("protected", 45)
                pristine()
                monitor("key", "ret")
            expect("disk", 90)
            monitor("key", "ret", "ret")
            if args.member:
                expect("member", 45)
                monitor("key", "tab", "ret")
            expect("confirm", 45)
            pristine()
            if args.system_gib:
                monitor("key", "shift-tab", *str(args.system_gib), "ret")
            monitor("key", *DISKS[args.bus], "ret", "spc", "ret")
            expect("finish", 900)
            require(target.stat().st_blocks > 0, "system disk unchanged")
            monitor("unplug", "usb" if args.uefi_usb else "cd")
            monitor("finish", args.finish)
            print("OK QMP verified installer", args.finish, flush=True)
        with launch("boot") as proc:
            deadline = time.monotonic()+360
            while time.monotonic() < deadline:
                require(proc.poll() is None, "installed system did not start")
                time.sleep(3)
                if not (vm/"qmp.sock").is_socket():
                    continue
                try:
                    # No credentials. Use only the self-signed certificate of
                    # this short-lived loopback listener for the status check.
                    pem = ssl.get_server_certificate(("127.0.0.1", port), timeout=4)
                except OSError:
                    continue
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations(cadata=pem)
                with contextlib.closing(http.client.HTTPSConnection("127.0.0.1", port, timeout=20, context=ctx)) as conn:
                    conn.request("GET", "/api/session")
                    response = conn.getresponse()
                    state = json.loads(response.read(65536))
                    require(response.status == 200 and state["version"] == version and state["setup"] is True
                            and state["managed"] is True and state["demo"] is False, "unexpected first boot")
                time.sleep(4)
                capture("first-boot")
                print("OK installed ZSLM NAS", version, "HTTPS ready for first registration", flush=True)
                monitor("powerdown")
                break
            else:
                raise SystemExit("no HTTPS on first boot")
        verify_installed(target, pem, args.system_gib)


if __name__ == "__main__":
    main()
