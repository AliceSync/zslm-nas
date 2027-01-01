#!/usr/bin/env python3
"""Consume a disposable qemu.sh VM. The random admin credentials are discarded."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile
import threading


def require(value, reason):
    if not value:
        raise SystemExit(reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vm", type=Path)
    parser.add_argument("fingerprint", help="SHA-256 observed on the virtual console")
    parser.add_argument("--port", default=19443, type=int)
    parser.add_argument("--ssh-port", type=int, help="also check SSH, sudo and root login policy")
    parser.add_argument("--consume-vm", action="store_true", required=True,
                        help="register and discard test credentials in this disposable VM")
    args = parser.parse_args()
    check_vm(args)


def check_vm(args, lab_check=None, *, existing_md=False, relay_pool=False):
    require(1024 <= args.port <= 65535 and (args.ssh_port is None or
            1024 <= args.ssh_port <= 65535 and args.ssh_port != args.port), "invalid local port")
    st = args.vm.stat()
    require(os.getuid() != 0 and st.st_uid == os.getuid() and not st.st_mode & 0o077 and
            (args.vm / "qmp.sock").is_socket() and (args.vm / "disk.img").is_file(),
            "use a running disposable VM, never a production host")
    pin = args.fingerprint.replace(":", "").lower()
    require(re.fullmatch(r"[0-9a-f]{64}", pin), "invalid TLS fingerprint")
    endpoint = "127.0.0.1"
    origin = f"https://{endpoint}:{args.port}"

    def request(path, payload=None, cookie=None, csrf=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        # The self-signed leaf is pinned before any request body is sent.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(endpoint, args.port, context=context, timeout=150)
        try:
            conn.connect()
            require(hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() == pin, "TLS pin mismatch")
            body = json.dumps(payload).encode() if payload is not None else None
            headers = {"Content-Type": "application/json", "Origin": origin, "X-ZSLM-NAS": "1"}
            if cookie:
                headers["Cookie"] = cookie
            if csrf:
                headers["X-CSRF-Token"] = csrf
            conn.request("POST" if body else "GET", "/api/" + path, body, headers)
            resp = conn.getresponse()
            return resp.status, resp.getheader("Set-Cookie", "").split(";")[0], json.loads(resp.read())
        finally:
            conn.close()

    status, _, state = request("session")
    require(status == 200 and state["setup"] and state["managed"] and not state["demo"],
            "expected an unclaimed, managed test VM")
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "lab"
        pub = ""
        if args.ssh_port:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            pub = key.with_suffix(".pub").read_text().strip()
        barrier = threading.Barrier(4)

        def register(i):
            account = dict(user=f"lab{i}", password=secrets.token_urlsafe(24), publicKey=pub)
            barrier.wait(timeout=10)
            return account, request("setup", account)

        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(register, range(4)))
        codes = sorted(result[0] for _, result in results)
        if codes != [200, 409, 409, 409]:
            errors = {str(body.get("error", ""))[:104] for _, (code, _, body) in results if code >= 400}
            raise SystemExit(f"unexpected setup responses: {codes}, {sorted(errors)}")
        require(all((code == 200) == bool(cookie) for _, (code, cookie, _) in results), "wrong session count")
        user, (_, _, session) = next(item for item in results if item[1][0] == 200)
        require(session.get("role") == "admin" and not session.get("systemError"),
                "web account or system activation failed")
        require(request("session")[2]["setup"] is False, "setup remained open")
        require(request("setup", user)[0] == 409, "duplicate registration")
        code, cookie, login = request("login", {"user": user["user"], "password": user["password"]})
        require(code == 200 and cookie.startswith("__Host-zslmnas="), "login failed")
        print(f"ZSLM NAS {state['version']}: one admin, three conflicts, replay rejected, login OK")
        code, _, inventory = request("host?op=inventory", cookie=cookie)
        disks = {d["serial"]: d for d in inventory.get("disks", [])}
        system_disk = disks.get("ZSLMNAS-QEMU-01", {})
        require(code == 200 and system_disk.get("blocked") and "/" in system_disk.get("mounts", []),
                "missing or unprotected virtual system disk")
        count = int((args.vm / "storage").read_text().split()[1])
        require(0 <= count <= 10 and (not existing_md or count == 3), "unexpected storage metadata")
        for number in range(1, count+1):
            disk = disks.get(f"ZSLMNAS-DATA-{number}", {})
            image = args.vm / f"data{number}.img"
            length = image.lstat().st_size
            require(image.is_file() and not image.is_symlink() and 2*2**30 <= length <= 20*2**30 and
                    length % 2**30 == 0 and disk.get("size") == length and
                    disk.get("sequence") and not disk.get("mounts"),
                    "expected an identifiable, unmounted virtual data disk")
            if existing_md:
                require(disk.get("blocked") and disk.get("fstype") == "linux_raid_member",
                        "existing RAID5 member not protected")
            else:
                require(not disk.get("blocked"), "expected an empty data disk")
        print("System disk protected, QEMU data disks:", count, "existing RAID5" if existing_md else "empty")
        if relay_pool:
            # smoke-cloud creates exactly one fresh, serial-bound data image.
            # An ordinary check-setup invocation never changes disk layout.
            require(not existing_md and count == 1 and not inventory.get("volumes") and
                    len(disks) == 2 and image.lstat().st_nlink == 1 and length == 2*2**30 and
                    disk["name"] == "vdb" and system_disk["name"] == "vda" and
                    not disk.get("fstype") and login.get("csrf"), "unexpected relay test disk")
            preview = dict(op="plan", name="spare", level="single", disks=["vdb"])
            code, _, result = request("host", dict(request=preview), cookie, login["csrf"])
            plan = result.get("plan", {})
            require(code == 200 and plan.get("level") == "single" and
                    [item["name"] for item in plan["disks"]] == ["vdb"] and
                    plan["phrase"].startswith("ERASE spare ") and plan.get("token"),
                    "wrong lab pool preview")
            commit = dict(op="commit", token=plan["token"], confirm=plan["phrase"])
            code, _, _ = request("host", dict(request=commit, password=user["password"]), cookie, login["csrf"])
            require(code == 200, "lab data pool creation failed")
            code, _, listing = request("homes", cookie=cookie)
            require(code == 200 and [item["path"] for item in listing["homes"]] ==
                    ["/spare/user/"+user["user"]], "relay test missing per-account folder")
        if args.ssh_port:
            # Match the guest's public SSH key to the identity observed over
            # the pinned TLS session before sending a password to sudo.
            code, _, system = request("system", cookie=cookie)
            pin_ssh = system.get("hostFingerprint", "")
            require(code == 200 and pin_ssh.startswith("SHA256:"), "missing SSH host fingerprint")
            known = Path(tmp) / "known_hosts"
            record = subprocess.check_output(["ssh-keyscan", "-T", "20", "-t", "ed25519",
                                              "-p", str(args.ssh_port), endpoint], text=True,
                                             stderr=subprocess.DEVNULL, timeout=30)
            # Some OpenSSH versions print a server banner comment to stdout.
            keys = [line for line in record.splitlines() if line and not line.startswith("#")]
            expected = f"[{endpoint}]:{args.ssh_port} ssh-ed25519 "
            require(len(keys) == 1 and re.fullmatch(re.escape(expected) + r"[a-zA-Z0-9+/]+=*", keys[0]),
                    "invalid SSH host key")
            known.write_text(keys[0] + "\n")
            info = subprocess.check_output(["ssh-keygen", "-l", "-E", "sha256", "-f", known], text=True)
            require(info.split()[1] == pin_ssh, "SSH host key mismatch")
            # All commands are read-only. Never attempt a root login.
            cmds = ("set -eu; test $(id -u) != 0; "
                    "sudo -Sk -p '' /bin/sh -ec 'test $(id -u) = 0; /usr/sbin/sshd -T' "
                    "| grep -x 'permitrootlogin no'; "
                    "systemctl is-active zslm-nas zslm-nas-agent; uname -r; "
                    "findmnt -n -o FSTYPE,SIZE /; "
                    "grep -E '^(DHCP|Address|Gateway|DNS|MACAddress)=' /etc/systemd/network/20-zslm-nas.network")
            ssh = ["ssh", "-F", "/dev/null", "-i", key, "-o", "IdentitiesOnly=yes",
                            "-o", "BatchMode=yes", "-o", "ConnectTimeout=20",
                            "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlgorithms=ssh-ed25519",
                            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentityAgent=none",
                            "-o", f"UserKnownHostsFile={tmp}/known_hosts", "-p", str(args.ssh_port),
                            f"{user['user']}@{endpoint}"]
            subprocess.run([*ssh, cmds],
                           input=user["password"]+"\n", text=True, check=True, timeout=120)
            print("SSH as non-root administrator, shared web/sudo credential, root policy and services OK")
            if lab_check is not None:
                lab_check(ssh, user)


if __name__ == "__main__":
    main()
