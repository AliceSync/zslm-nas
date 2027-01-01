#!/usr/bin/env python3
"""Verify a private QEMU guest, its network policy and the Linux relay kit.

Only this process can select the disposable VM, callbacks and loopback ports.
There is no remote target option. No dependency manager or external server.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "tools/lab"
check_vm = runpy.run_path(str(LAB / "check-setup.py"))["check_vm"]


def require(ok, msg):
    if not ok:
        raise SystemExit(msg)


def checked_copy(path, digest, target):
    require(path.is_file() and not path.is_symlink() and re.fullmatch("[a-fA-F0-9]{64}", digest),
            "expected a regular file and SHA-256")
    with path.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    with target.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == digest.lower(), "SHA-256 mismatch")


def prepare_disk(wd, args):
    # A private builder can use its verified raw file directly and avoid a
    # second compression/decompression cycle. Verify the private copy.
    if args.image.suffix == ".img":
        src = args.image
        require(src.is_file() and not src.is_symlink() and src.stat().st_size == 16*2**30 and
                re.fullmatch("[0-9a-fA-F]{64}", args.image_sha), "use a verified 16 GiB raw disk")
        subprocess.run(["cp", "--sparse=always", "--reflink=auto", "--", src, wd/"disk.img"], check=True)
        with (wd/"disk.img").open("rb") as f:
            require(hashlib.file_digest(f, "sha256").hexdigest() == args.image_sha.lower(), "raw disk hash")
        return
    checked_copy(args.image, args.image_sha, wd/"disk.img.xz")
    data = subprocess.check_output(["xz", "--robot", "--list", "disk.img.xz"], cwd=wd, text=True)
    totals = next(line.split("\t") for line in data.splitlines() if line.startswith("totals\t"))
    require(int(totals[4]) == 16*2**30, "use a standard 16 GiB release disk")
    subprocess.run(["bash", "-euo", "pipefail", "-c",
                    "xz -dc disk.img.xz | cp --sparse=always /dev/stdin disk.img"], cwd=wd, check=True)
    (wd/"disk.img.xz").unlink()



def prepare(wd, args):
    prepare_disk(wd, args)
    checked_copy(args.kit, args.kit_sha, wd/"server.tar.gz")
    build = """. ./scripts/offline.sh
check_source
GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -ldflags='-s -w -buildid=' -o "$1" ./tools/lab/cloudcheck
"""
    subprocess.run(["bash", "-eu", "-c", build, "build", wd/"cloudcheck"], cwd=ROOT, check=True)


def ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


def first_boot(child, vm, port):
    # As in smoke-host.mjs, pin first boot of this freshly verified local disk.
    # The device's SSH key is independently checked through the pinned NAS API.
    end = time.monotonic() + 420
    while time.monotonic() < end:
        require(child.poll() is None, "QEMU exited before guest HTTPS")
        time.sleep(2)
        if not (vm/"qmp.sock").is_socket():
            continue
        try:
            with socket.create_connection(("127.0.0.1", port), 6) as conn:
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                tls.check_hostname = False
                tls.verify_mode = ssl.CERT_NONE
                with tls.wrap_socket(conn) as stream:
                    pin = hashlib.sha256(stream.getpeercert(True)).hexdigest()
        except OSError:
            continue
        require(subprocess.check_output([sys.executable, "-I", LAB/"monitor.py", vm, "status"],
                                        text=True, timeout=12).strip() == "running", "missing VM")
        return pin
    raise SystemExit("guest HTTPS timed out")


def verify(wd, guest_pin, ssh, user):
    def command(cmd, payload=b"", timeout=120):
        result = subprocess.run([*ssh, cmd], input=payload, stdout=subprocess.PIPE, timeout=timeout)
        require(result.returncode == 0, "guest verification step failed")
        return result.stdout.decode()

    def sudo(cmd):
        # Password goes to sudo's stdin. Never put secrets in argv or files.
        return command("sudo -Sk -p '' " + cmd, (user["password"]+"\n").encode())

    def upload(file, name):
        with file.open("rb") as data:
            subprocess.run([*ssh, "umask 077; set -C; cat > " + name], stdin=data, check=True, timeout=160)

    upload(wd/"server.tar.gz", "server.tar.gz")
    upload(wd/"cloudcheck", "cloudcheck")
    print("Uploaded verified guest-only tools")
    command("set -eu; chmod 700 cloudcheck; mkdir kit; tar xzf server.tar.gz --strip-components=1 -C kit; "
            "./kit/install.sh --check; ./cloudcheck prepare")
    # The fixture certificate is scoped to disposable guest units and apt-helper. No change
    # to the host, distribution CA certificates, or real systemd state.
    sudo("""/bin/sh -ec 'install -m644 ./resolver.crt /run/gn-test-resolver.crt
for s in zslm-nas-net zslm-nas-link zslm-nas; do
    dir=/run/systemd/system/$s.service.d
    mkdir -p "$dir"
    echo "[Service]" >"$dir/test.conf"
    echo "Environment=SSL_CERT_FILE=/run/gn-test-resolver.crt" >>"$dir/test.conf"
done
systemctl daemon-reload
systemctl restart zslm-nas zslm-nas-link'""")
    text = sudo("./kit/install.sh --name relay.zslmnas.test:9445 --zone devices.zslmnas.test --listen 127.0.0.1:9445")
    pins = re.findall(r"SHA-256 ([0-9A-F]{64})", text)
    require(len(pins) == 2 and pins[0] != pins[1], "missing distinct server certificates")
    print("Installed non-root relay as a systemd service")
    sudo("""/bin/sh -ec 'systemctl is-active --quiet zslm-nas-server
test "$(systemctl show -p User --value zslm-nas-server)" = zslm-nas-server
for unit in zslm-nas zslm-nas-agent zslm-nas-link; do systemctl is-active --quiet "$unit"; done
/usr/sbin/sshd -T | grep -x "permitrootlogin no"'""")
    cfg = dict(web=user["password"], account=user["user"], nas=guest_pin, public=pins[0], panel=pins[1])
    print("Checking system resolver, authenticated proxy and NAS authorization")
    result = subprocess.run([*ssh, "./cloudcheck verify"], input=json.dumps(cfg).encode(), timeout=720)
    require(result.returncode == 0, "guest cloud, DNS or proxy verification failed")
    before = sudo("-u zslm-nas-server /usr/local/bin/zslm-nas-server info")
    sudo("./kit/install.sh --upgrade")
    after = sudo("-u zslm-nas-server /usr/local/bin/zslm-nas-server info")
    require(before == after, "upgrade replaced relay identity")
    print("Verified in-place upgrade preserved both certificates")
    sudo("systemctl stop zslm-nas-server")
    backup = json.loads(sudo("-u zslm-nas-server /usr/local/bin/zslm-nas-server backup"))
    devices = list(backup["Devices"].values())
    require(len(devices) == 1 and devices[0]["disabled"] and not devices[0]["tokens"] and
            not devices[0].get("bound") and not devices[0]["current"], "backup kept credentials")
    sudo("./kit/uninstall.sh --keep-state")
    sudo("./kit/install.sh --upgrade")
    require(before == sudo("-u zslm-nas-server /usr/local/bin/zslm-nas-server info"),
            "service reinstall changed identity")
    sudo("./kit/uninstall.sh --keep-state")
    print("Verified upgrade, suspended backup, removal and reinstall")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("image_sha")
    parser.add_argument("kit", type=Path)
    parser.add_argument("kit_sha")
    args = parser.parse_args()
    require(os.getuid() != 0 and sys.platform == "linux", "run as an ordinary Linux user")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="gn-cloud-") as tmp:
        wd = Path(tmp)
        require(shutil.disk_usage(tmp).free >= 12*2**30, "allow at least 12 GiB temporary space")
        prepare(wd, args)
        vm = wd/"vm"
        port, sshport = ports()
        env = dict(os.environ, ZSLMNAS_VM_DISPLAY="none", ZSLMNAS_VM_PORT=str(port),
                   ZSLMNAS_VM_SSH=str(sshport), ZSLMNAS_VM_DATA="1", ZSLMNAS_VM_BUS="virtio",
                   ZSLMNAS_VM_DATA_GIB="2", ZSLMNAS_VM_DATA_BUS="virtio",
                   ZSLMNAS_VM_FIRMWARE="bios")
        child = subprocess.Popen([ROOT/"scripts/qemu.sh", "raw", vm, wd/"disk.img"], env=env,
                                 stdin=subprocess.DEVNULL)
        try:
            pin = first_boot(child, vm, port)
            require(child.poll() is None, "guest terminated")
            print("Started private Debian VM with restricted user networking")
            check_vm(SimpleNamespace(vm=vm, fingerprint=pin, port=port, ssh_port=sshport),
                     lambda ssh, user: verify(wd, pin, ssh, user), relay_pool=True)
            subprocess.run([sys.executable, "-I", LAB/"monitor.py", vm, "powerdown"], check=True)
            require(child.wait(150) == 0, "guest shutdown failed")
            print("PASS  fresh image, SSH, relay, required proxy, DoH, remote auth and recovery")
        finally:
            if child.poll() is None:
                child.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(10)
                if child.poll() is None:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    main()
