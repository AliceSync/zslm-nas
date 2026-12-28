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

from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
MONITOR = ROOT / "tools/lab/monitor.py"
DISKS = {"virtio": "vda", "sata": "sda", "nvme": "nvme0n1"}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def matches(frame, reference, box):
    """Compare a stable region in the installer's letterboxed 1024x768 canvas."""
    w, h = frame.size
    dw, dh = min(w, h*1024//768), min(h, w*768//1024)
    ox, oy = (w-dw)//2, (h-dh)//2
    if dw < 640 or dh < 480:
        return False
    seen = errors = 0
    for y in range(box[1]*dh//768, box[3]*dh//768, 3):
        for x in range(box[0]*dw//1024, box[2]*dw//1024, 3):
            a = frame.getpixel((ox+x, oy+y))
            b = reference.getpixel((x*1024//dw, y*768//dh))
            errors += sum(abs(i-j) for i, j in zip(a, b))
            seen += 1
    return seen > 0 and errors < 12 * seen


def focused_disk(frame):
    # The preview shows an example selection. In a fresh live session
    # there must instead be a blue focus line on the first unselected row.
    w, h = frame.size
    dw, dh = min(w, h*1024//768), min(h, w*768//1024)
    left, top = (w-dw)//2, (h-dh)//2
    def pixel(x, y):
        return frame.getpixel((left + (x*dw+1023)//1024, top + (y*dh+767)//768))
    return all(pixel(x, 208) == (17, 101, 214) for x in (415, 512, 845)) and pixel(379, 245) == (255, 255, 255)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso", type=Path)
    p.add_argument("sha256", help="independently verified ISO SHA-256")
    p.add_argument("--uefi-usb", action="store_true", help="UEFI USB instead of BIOS CD")
    p.add_argument("--bus", choices=DISKS, default="virtio")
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
    with tempfile.TemporaryDirectory(prefix="go-nas-smoke-") as tmp:
        lab = Path(tmp)
        vm = lab/"vm"
        subprocess.run([ROOT/"scripts/build-installer.sh", lab/"ui"], check=True)
        subprocess.run([lab/"ui/installer", "--preview", lab/"reference"], check=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = dict(os.environ, GONAS_VM_PORT=str(port), GONAS_VM_SSH="", GONAS_VM_DISPLAY="none",
                   GONAS_VM_DATA="0", GONAS_VM_BUS=args.bus,
                   GONAS_VM_FIRMWARE="uefi" if args.uefi_usb else "bios")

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
                           timeout=30, stdout=subprocess.DEVNULL)

        def capture(name):
            path = vm/"screen.png"
            path.unlink(missing_ok=True)
            monitor("shot", path.name)
            if args.screenshots:
                shutil.copyfile(path, args.screenshots/(name+".png"))
            with Image.open(path) as im:
                return im.convert("RGB")

        def expect(stage, timeout):
            stop = time.monotonic() + timeout
            with Image.open(lab/"reference"/(stage+".png")) as im:
                reference = im.convert("RGB")
            while time.monotonic() < stop:
                require(proc.poll() is None, "QEMU exited before "+stage)
                time.sleep(2 if stage != "finish" else 4)
                if not (vm/"qmp.sock").is_socket():
                    continue
                frame = capture(stage)
                box = (90, 175, 460, 252) if stage == "welcome" else (335, 87, 660, 144)
                if not matches(frame, reference, box):
                    if stage == "finish" and matches(frame, failure, box):
                        raise SystemExit("installer reported failure")
                    continue
                if stage in ("network", "disk"):
                    # No pending hardware scan or message. Require a real
                    # selectable first disk, not just the screen heading.
                    if not matches(frame, reference, (345, 600, 655, 638)):
                        continue
                    if stage == "disk" and not focused_disk(frame):
                        continue
                print("OK", stage, flush=True)
                return
            raise SystemExit("installer did not reach "+stage)

        with Image.open(lab/"reference/failure.png") as im:
            failure = im.convert("RGB")
        with launch("usb" if args.uefi_usb else "install") as proc:
            expect("welcome", 360)
            monitor("key", "ret")
            expect("network", 90)
            monitor("key", "ret")
            expect("disk", 90)
            monitor("key", "ret", "ret")
            expect("confirm", 45)
            target = vm/"disk.img"
            require(target.is_file() and not target.is_symlink() and target.stat().st_nlink == 1 and
                    target.stat().st_size == 24 * 2**30 and target.stat().st_blocks == 0 and
                    (vm/"storage").read_text().strip() == args.bus+" 0", "unexpected VM storage")
            monitor("key", *DISKS[args.bus], "ret", "spc", "ret")
            expect("finish", 900)
            require(target.stat().st_blocks > 0, "system disk unchanged")
            monitor("key", "ret")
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
                print("OK installed Go NAS", version, "HTTPS ready for first registration", flush=True)
                monitor("powerdown")
                break
            else:
                raise SystemExit("no HTTPS on first boot")


if __name__ == "__main__":
    main()
