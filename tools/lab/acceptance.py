#!/usr/bin/env python3
"""Run isolated NAS acceptance tests in series using verified local inputs.

Supply a trusted SHA-256 for each file. The harness never chooses an existing
guest, network target or block device. No images, packages or tools are fetched.
"""
import argparse
import contextlib
import hashlib
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import time

LAB = Path(__file__).resolve().parent
PYTHON = [sys.executable, "-I", "-u"]
MEDIA = {
    "member": ["--member", "--bus", "virtio"],
    "partition": ["--partition-member", "--bus", "nvme", "--system-gib", "20"],
    "bios": ["--bus", "sata", "--finish", "reboot"],
    "uefi": ["--uefi-cd", "--bus", "scsi", "--finish", "reboot"],
    "usb": ["--uefi-usb", "--bus", "nvme", "--system-gib", "16", "--finish", "off"],
}
SYSTEM = {"availability": ["--availability"], "accounts": ["--accounts"], "privacy": ["--privacy"],
          "sftp": ["--sftp"],
          "applications": ["--applications"], "interfaces": ["--interfaces"], "firewall": ["--firewall"],
          "hardware": ["--hardware"], "standby": ["--standby"], "fault": [], "missing": ["--missing"],
          "raid5": ["--initial-sync", "5"],
          "raid6": ["--initial-sync", "6"], "raid10": ["--initial-sync", "10"]}
DEFAULT = ["replace", "xfs", *SYSTEM, "entry", "raid1", "rebuild"]
OPTIONAL = {"autotask": ["autotask"], "probe": ["link"], "infrastructure_mirror": ["ups"], "iso": [*MEDIA, "vm", "nested"], "sharing_mirror": ["sharing"],
            "zfs_mirror": ["packages", "zfs"], "relay": ["relay"], "deb": ["lifecycle"], "containers_mirror": ["components"],
            "program": ["program"]}
CASES = DEFAULT + [case for group in OPTIONAL.values() for case in group]


def options():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", type=Path, help="16 GiB .img or .img.xz")
    p.add_argument("image_sha")
    p.add_argument("output", type=Path, help="new, private directory for logs and screenshots")
    p.add_argument("--only", choices=CASES, nargs="+", help="run just these cases, in this order")
    p.add_argument("--dry-run", action="store_true", help="show selected cases without opening input files")
    p.add_argument("--sparse-lab", action="store_true",
                   help="monitor free space while using disposable sparse images on smaller filesystems")
    p.add_argument("--program", nargs=2, metavar=("NEW_INSTALLER", "SHA256"),
                   help="locally built newer installer for temporary release-signing test")
    p.add_argument("--autotask", type=Path, help="pinned official AutoTask standard Linux amd64 archive")
    p.add_argument("--probe", nargs=2, metavar=("PROBE_ISO", "SHA256"), help="local diskless TCP/UDP probe image")
    p.add_argument("--infrastructure-mirror", type=Path, help="local signed --infrastructure-lab archive for NUT")
    p.add_argument("--iso", nargs=2, metavar=("ISO", "SHA256"))
    p.add_argument("--reference", type=Path, help="installer --preview directory from the same build")
    p.add_argument("--sharing-mirror", type=Path, help="local signed --sharing-lab archive")
    p.add_argument("--containers-mirror", type=Path, help="local signed --containers-lab archive for the components suite")
    p.add_argument("--zfs-mirror", type=Path, help="local signed --zfs-lab archive")
    p.add_argument("--relay", nargs=2, metavar=("AMD64_KIT", "SHA256"))
    p.add_argument("--deb", nargs=2, metavar=("NAS_DEB", "SHA256"), help="also test package reinstall")
    a = p.parse_args()
    a.cases = a.only or DEFAULT + [case for key, group in OPTIONAL.items() if getattr(a, key) for case in group]
    if len(set(a.cases)) != len(a.cases):
        p.error("choose each test once")
    for key, group in OPTIONAL.items():
        if set(group).intersection(a.cases) and not getattr(a, key):
            p.error("missing --"+key.replace("_", "-"))
    if a.reference and not a.iso:
        p.error("--reference requires --iso")
    if not a.image.name.endswith((".img", ".img.xz")):
        p.error("expected local .img or .img.xz")
    for pair in ([a.image, a.image_sha], a.iso, a.relay, a.deb, a.probe, a.program):
        if pair and not re.fullmatch(r"[a-fA-F0-9]{64}", pair[1]):
            p.error("supply each SHA-256 from a trusted source")
    return a


def command(a, case, img):
    disk = [img, a.raw_sha]
    store = [*PYTHON, LAB/"smoke-storage.py", *disk]
    browser = [LAB/"browser-test.sh"]
    shots = a.output/case
    refs = ["--reference", a.reference] if a.reference else []
    if case in SYSTEM:
        return [*store, *SYSTEM[case]]
    if case in MEDIA:
        return [*PYTHON, LAB/"smoke-iso.py", *a.iso, "--screenshots", shots, *refs, *MEDIA[case]]
    if case == "program":
        return [*browser, "--program", *disk, shots, *a.program]
    if case == "autotask":
        return [*browser, "--autotask", *disk, shots, a.autotask]
    if case == "link":
        return [*store, "--link-probe", *a.probe]
    if case == "ups":
        return [*store, "--ups-mirror", a.infrastructure_mirror]
    if case == "components":
        return [*store, "--containers-mirror", a.containers_mirror]
    if case == "sharing":
        return [*store, "--sharing-mirror", a.sharing_mirror]
    if case == "lifecycle":
        return [*store, "--lifecycle", "--candidate-deb", *a.deb]
    if case == "relay":
        return [*PYTHON, LAB/"smoke-cloud.py", *disk, *a.relay]
    if case in ("zfs", "packages"):
        flag = "--zfs-mirror" if case == "zfs" else "--package-mirror"
        extras = []
        if case == "zfs" and a.containers_mirror and a.containers_mirror.resolve() == a.zfs_mirror.resolve():
            extras.append("--zfs-containers")
        return [*browser, "--maintenance", *disk, shots, flag, a.zfs_mirror, *extras]
    if case == "nested":
        return [*browser, "--nested", *disk, shots, *a.iso, *refs]
    if case == "vm":
        return [*browser, "--vm", *disk, shots, a.iso[1]]
    if case in ("entry", "raid1", "rebuild", "replace", "xfs"):
        return [*browser, "--"+case, *disk, shots]
    raise ValueError("unknown lab")


def run_case(cmd, env, log, scratch=None):
    child = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=log,
                             stderr=subprocess.STDOUT, start_new_session=True)
    try:
        if scratch is None:
            return child.wait()
        while True:
            if shutil.disk_usage(scratch).free < 4*2**30:
                raise SystemExit("under 4 GiB left in scratch storage, stopping the private test VM")
            try:
                return child.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass
    except BaseException:
        # A canceled run must not orphan QEMU, Chromium or its driver.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=20)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        raise


def main():
    a = options()
    print("Tests:", " ".join(a.cases), flush=True)
    if a.dry_run:
        return
    helpers = runpy.run_path(str(LAB/"smoke-cloud.py"))
    require = helpers["require"]
    require(os.getuid() != 0 and sys.platform == "linux", "run as an ordinary Linux user")
    require(a.output.parent.is_dir() and not a.output.exists() and not a.output.is_symlink(),
            "choose a new directory under an existing parent")
    os.umask(0o077)
    a.output = a.output.absolute()

    def interrupt(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    with tempfile.TemporaryDirectory(prefix="nas-check-") as scratch:
        wd = Path(scratch)
        need = 16
        if {"components", "link", "fault", "raid5", "raid6", "raid10", "rebuild"}.intersection(a.cases):
            need = 24
        if "zfs" in a.cases:
            need = 26
        if "nested" in a.cases:
            need = 36
        if "hardware" in a.cases:
            need = 44  # Four 7-GiB drives plus the verified image and ISO.
        # This option is only for trusted disposable lab disks. It never
        # reduces the guest's nominal capacity or bypasses checksum checks.
        if a.sparse_lab:
            need = 20
        require(shutil.disk_usage(wd).free >= need*2**30, f"allow {need} GiB temporary space")
        # Decompress once, then use the individual tests' verified sparse
        # copies, disk serial guards, host-key checks and independent setups.
        helpers["prepare_disk"](wd, a)
        img = wd/"disk.img"
        img.chmod(0o400)
        # prepare_disk verified the private copy. Only a compressed input
        # still needs a separate digest for its raw 16 GiB disk.
        a.raw_sha = a.image_sha.lower()
        if a.image.suffix == ".xz":
            with img.open("rb") as f:
                a.raw_sha = hashlib.file_digest(f, "sha256").hexdigest()
        print("Raw disk SHA-256:", a.raw_sha, flush=True)
        if a.iso and set(OPTIONAL["iso"]).intersection(a.cases):
            helpers["checked_copy"](Path(a.iso[0]), a.iso[1], wd/"install.iso")
            a.iso = [wd/"install.iso", a.iso[1].lower()]
        a.output.mkdir(mode=0o700)
        with (a.output/"results.tsv").open("x", encoding="utf-8", buffering=1) as results:
            results.write("test\tstatus\tseconds\n")
            for case in a.cases:
                env = dict(os.environ, ZSLMNAS_VM_DATA_GIB={"nested": "20", "components": "5", "autotask": "4", "hardware": "7", "link": "7"}.get(case, "2"))
                env.setdefault("ZSLMNAS_VM_MIB", "2560" if case == "nested" else "2304")
                env.pop("ZSLMNAS_LAB_WATCHED", None)
                if a.sparse_lab:
                    require(shutil.disk_usage(wd).free >= 14*2**30, "allow 14 GiB after staging the original images")
                    env["ZSLMNAS_LAB_WATCHED"] = "1"
                path = a.output/(case+".log")
                print("RUN ", case, path, flush=True)
                start = time.monotonic()
                status = "INTERRUPTED"
                try:
                    with path.open("xb") as log:
                        code = run_case(command(a, case, img), env, log, wd if a.sparse_lab else None)
                    status = "PASS" if code == 0 else "FAIL"
                finally:
                    seconds = int(time.monotonic()-start)
                    results.write(f"{case}\t{status}\t{seconds}\n")
                    print(status, case, seconds, "seconds", flush=True)
                require(code == 0, f"stopped at {case}, see {path}")


if __name__ == "__main__":
    main()
