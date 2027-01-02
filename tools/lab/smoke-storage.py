#!/usr/bin/env python3
"""End-to-end disk protection in a NEW local QEMU guest with blank virtual disks.

The test takes a verified release file and its SHA-256, with an optional local ZFS archive. All operations
target the child VM, never a host block device, bridge, existing VM or URL.
"""
import argparse
import contextlib
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT/"tools/lab"
helpers = runpy.run_path(str(LAB/"smoke-cloud.py"))
require = helpers["require"]
LOCAL = "127.0.0.1"
_DATA_GIB = os.environ.get("ZSLMNAS_VM_DATA_GIB", "20")
require(re.fullmatch(r"[2-9]|1[0-9]|20", _DATA_GIB), "ZSLMNAS_VM_DATA_GIB must be 2..20")
DATA_GIB = int(_DATA_GIB)


def available_ports():
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(5):
            s = stack.enter_context(socket.socket())
            s.bind((LOCAL, 0))
            ports.append(s.getsockname()[1])
        return ports


def wait_for(probe, name, limit=120):
    end = time.monotonic()+limit
    while time.monotonic() < end:
        value = probe()
        if value:
            return value
        time.sleep(2)
    raise SystemExit("Timed out waiting for "+name)


class Guest:
    def __init__(self, child, ports, pin, ssh, user, power_cycle, capture=True):
        self.power_cycle = power_cycle
        self.child, self.pin, self.ssh, self.password = child, pin, ssh, user["password"]
        self.user = user["user"]
        self.public_key = user["publicKey"]
        self.port, _, self.http, self.alt = ports
        self.ui_dir = None
        if capture and os.environ.get("ZSLMNAS_UI_LAB") == "1":
            self.ui_dir = Path(os.environ["ZSLMNAS_UI_SHOTS"]).absolute()
            self.ui_dir.mkdir(mode=0o700)
        self.login()

    def browser_view(self, mode, cwd=None, **kwargs):
        require(self.ui_dir is not None and mode in ("program","replace", "restore", "repair", "adopt", "destroy", "drain", "reuse", "compile", "stop", "nested", "autotask"), "unknown browser check")
        self.live()
        self.sudo('test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01')
        view = "storage-view.mjs" if mode in ("replace", "restore", "repair", "adopt", "destroy", "drain", "reuse") else "maintenance-view.mjs"
        if mode == "program":
            view = "program-view.mjs"
        if mode == "nested":
            view = "nested-view.mjs"
        if mode == "autotask":
            view = "autotask-view.mjs"
        payload = dict(port=self.port, user=self.user, password=self.password, pin=self.pin, mode=mode, **kwargs)
        subprocess.run(["node", LAB/view, self.ui_dir], input=json.dumps(payload), text=True, check=True,
                       cwd=cwd, timeout=2400 if mode == "nested" else 155)
        self.live()

    def login(self):
        self.cookie = self.csrf = ""
        state = self.api("login", dict(user=self.user, password=self.password))
        self.csrf = state["csrf"]
        require(state["role"] == "admin" and not state.get("separateSSH") and
                state["ssh"] == self.user, "wrong administrator identity")

    def live(self):
        require(self.child.poll() is None and self.ssh[-1].endswith("@"+LOCAL), "private guest exited")

    def api(self, path, payload=None, expected=200, port=None, raw=False, watch=None, addon=None):
        self.live()
        port = port or self.port
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # leaf pin checked before any HTTP bytes
        with contextlib.closing(http.client.HTTPSConnection(LOCAL, port, context=context, timeout=300)) as c:
            c.connect()
            require(hashlib.sha256(c.sock.getpeercert(True)).hexdigest() == self.pin, "guest pin changed")
            headers = {"Origin": "https://"+LOCAL+":"+str(port), "X-ZSLM-NAS": "1",
                       "Cookie": self.cookie, "X-CSRF-Token": self.csrf, "Content-Type": "application/json"}
            if addon:
                require(path == "addons/autotask" and isinstance(payload, bytes), "unexpected component upload")
                headers.update({"X-Addon-Version": addon[0], "X-Addon-Revision": addon[1]})
            if watch:
                headers = {"X-ZSLM-Reboot": watch}
            if isinstance(payload, (bytes, io.BufferedReader)):
                if isinstance(payload, io.BufferedReader):
                    headers["Content-Length"] = str(os.fstat(payload.fileno()).st_size-payload.tell())
                method = "PUT"
                headers["Content-Type"] = "application/octet-stream"
            elif payload is not None:
                method = "PUT" if path == "theme" else "POST"
                payload = json.dumps(payload).encode()
            else:
                method = "GET"
            c.request(method, "/api/"+path, payload, headers)
            r = c.getresponse()
            for value in r.headers.get_all("Set-Cookie", []):
                if value.startswith("__Host-zslmnas="):
                    self.cookie = value.split(";")[0]
            data = r.read(4 << 20)
            if r.status not in (expected if isinstance(expected, tuple) else (expected,)):
                err = ""
                with contextlib.suppress(Exception):
                    err = json.loads(data).get("error", "")[:160]
                raise SystemExit(f"{method} {path}: {r.status}, expected {expected}. {err}")
            return data if raw else json.loads(data or b"{}")

    def sudo(self, cmd, password=None):
        self.live()
        # The private key and known_hosts are new and local to this lab.
        # Only the pinned SSH child executes the following read or mutation.
        result = subprocess.run([*self.ssh, "sudo -Sk -p '' /bin/sh -ec "+shlex.quote(cmd)],
                                input=(password or self.password)+"\n", text=True, stdout=subprocess.PIPE,
                                check=True, timeout=180)
        return result.stdout

    def passt_route(self):
        # slirp restrict=on omits the gateway from its DHCP offer. A route
        # in this disposable guest (only) lets passt offer DHCP while the
        # outer QEMU still blocks all connections out of the test network.
        print(self.sudo(r"""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
nic=$(ip -o -4 addr | awk '$4 == "10.0.2.15/24" {print $2;exit}')
test "$(cat "/sys/class/net/$nic/address")" = 52:54:00:3a:00:01
if [ -z "$(ip -4 route show default)" ]; then
    ip -4 route add default via 10.0.2.2 dev "$nic" metric 105
fi
ip -4 route show default
""").strip())

    def upgrade(self, package, digest):
        """Optional developer fast path. Install only in the fresh, pinned VM."""
        self.live()
        with package.open("rb") as data:
            subprocess.run([*self.ssh, "umask 077; set -C; cat >candidate.deb"], stdin=data,
                           check=True, timeout=180)
        # Check the known disk again, then verify the frozen, root-owned copy.
        self.sudo('test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; '
                  'install -m 600 candidate.deb /run/zslm-nas-upgrade.deb; '
                  'cd /run; echo "'+digest+'  zslm-nas-upgrade.deb" | sha256sum -c -; '
                  'test "$(dpkg-deb -f zslm-nas-upgrade.deb Package)" = zslm-nas; '
                  'DEBIAN_FRONTEND=noninteractive dpkg -i zslm-nas-upgrade.deb; '
                  'systemctl is-active --quiet zslm-nas.service; systemctl is-active --quiet zslm-nas-agent.service')

        self.wait_web()
        print("OK in-guest candidate upgrade, same certificate and administrator")

    def wait_web(self):
        def ready():
            try:
                return self.api("session", expected=(200, 401)) is not None
            except (OSError, http.client.HTTPException):
                return False
        wait_for(ready, "package start")
        self.login()

    def lifecycle(self, digest):
        """Only target the test VM with the package just verified by upgrade()."""
        check = ('test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; '
                 'cd /run; echo "'+digest+'  zslm-nas-upgrade.deb" | sha256sum --strict -c -; '
                 'test "$(dpkg-deb -f zslm-nas-upgrade.deb Package)" = zslm-nas; '
                 'export DEBIAN_FRONTEND=noninteractive; ')
        path, data = "/scratch/keep.txt", secrets.token_bytes(1024)
        self.api("files?path="+path, data, (200, 201, 204))
        self.sudo(check+"""
systemctl stop zslm-nas.service zslm-nas-agent.service
dpkg -i zslm-nas-upgrade.deb
for unit in zslm-nas.service zslm-nas-agent.service zslm-nas-link.service; do
    test "$(systemctl show -p ActiveState --value "$unit")" = inactive
done
systemctl start zslm-nas-agent.service zslm-nas.service zslm-nas-link.service
""")
        self.wait_web()
        require(self.api("content?path="+path, raw=True) == data, "stopped upgrade lost data")
        print("OK package upgrade respected manually stopped services and retained test data")
        self.sudo(check+"""
dpkg --remove zslm-nas
test ! -e /usr/bin/zslm-nas
test ! -e /run/issue.d/50-zslm-nas.issue
test ! -L /etc/systemd/system/getty@.service.d/zslm-nas.conf
test ! -e /etc/systemd/system/ssh.service.d/zslm-nas.conf
test ! -e /usr/lib/systemd/system/libvirt-guests.service.d/90-zslm-nas.conf
test -s /var/lib/zslm-nas/policy.json
test -s /srv/zslm-nas/scratch/data/keep.txt
test -s /etc/apt/sources.list.d/zslm-nas.sources
test "$(readlink /etc/systemd/system-generators/zfs-mount-generator)" = /dev/null
for unit in zfs-import-cache zfs-import-scan zfs-mount zfs-mount@ zfs-share; do
    policy=/etc/systemd/system/$unit.service.d/90-zslm-nas.conf
    test -f "$policy" && test ! -L "$policy" || exit 1
    test "$(stat -c '%u:%g:%a' "$policy")" = 0:0:644
    printf '[Unit]\\nConditionPathExists=!/etc/zslm-nas/appliance\\n' | cmp -s - "$policy"
done
/usr/sbin/sshd -T | grep -qx 'permitrootlogin no'
""")
        self.ssh_password(self.password)
        print("OK removal preserved file, login policy, managed administrator, SSH and ZFS policy")
        self.sudo(check+"""
dpkg -i zslm-nas-upgrade.deb
test -z "$(dpkg --audit)"
for unit in zslm-nas-agent.service zslm-nas.service zslm-nas-link.service zslm-nas-maintain.timer; do
    systemctl is-enabled --quiet "$unit"
    systemctl is-active --quiet "$unit"
done
test -L /etc/systemd/system/getty@.service.d/zslm-nas.conf
test -s /etc/systemd/system/ssh.service.d/zslm-nas.conf
test -s /usr/lib/systemd/system/libvirt-guests.service.d/90-zslm-nas.conf
systemctl show -p After --value libvirt-guests.service | tr ' ' '\\n' | grep -Fxq libvirtd.service
""")
        self.wait_web()
        require(not self.api("session")["setup"] and self.api("content?path="+path, raw=True) == data,
                "reinstallation did not restore administrator or data")
        wait_for(lambda: self.pin.upper() in self.sudo("cat /run/issue.d/50-zslm-nas.issue 2>/dev/null || true"),
                 "login banner after package reinstall", 90)
        print("PASS  Debian reinstall preserved certificate, credentials and files and restored timer and login display")

    def host(self, op, expected=200, password=False, **options):
        data = dict(request=dict(op=op, **options))
        if password:
            data["password"] = self.password
        try:
            return self.api("host", data, expected)
        except SystemExit as exc:
            raise SystemExit(f"{op}: {exc}") from None

    def inventory(self):
        return self.api("host?op=inventory")

    def pool(self, name):
        return next((v for v in self.inventory().get("volumes", []) if v["name"] == name), None)

    def create(self, name, level, disks, **options):
        inv = self.inventory()
        device = {d["name"]: d for d in inv["disks"]}
        serials = {"vd"+letter: f"ZSLMNAS-DATA-{n}" for n, letter in enumerate("abcdefghij", 1)}
        require(all(k in serials and device[k]["serial"] == serials[k] and
                    device[k]["size"] == DATA_GIB*2**30 and not device[k].get("blocked") for k in disks),
                "not an idle QEMU test disk")
        plan = self.host("plan", name=name, level=level, disks=disks, **options)["plan"]
        require([d["name"] for d in plan["disks"]] == disks and plan["level"] == level
                and plan["phrase"].startswith("ERASE "+name+" "), "unexpected create plan")
        opts = dict(token=plan["token"], confirm=plan["phrase"])
        self.host("commit", expected=401, **opts)
        try:
            self.host("commit", password=True, **opts)
        except SystemExit:
            # Only read this disposable guest. Preserve the error and never
            # retry a commit after an uncertain on-disk result.
            with contextlib.suppress(Exception, SystemExit):
                inv = self.inventory()
                stage = next((v.get("stage") for v in inv.get("volumes", []) if v["name"] == name), "absent")
                print("Create failed, record stage", stage)
                for d in inv.get("disks", []):
                    if d["name"] in disks:
                        print("Test member", d["name"], "serial matches", d.get("serial") == serials[d["name"]],
                              "filesystem", d.get("fstype") or "undetermined", "mounts", len(d.get("mounts") or []))
            raise
        v = self.pool(name)
        # All new MD layouts wait for the agent's first identity check.
        # RAID 0 has no parity work and can be published on the next tick.
        pending = level in ("0", "1", "4", "5", "6", "10") and v["stage"] == "syncing"
        require(v["level"] == level and v["fsid"] and (v["mounted"] or pending),
                f"pool creation failed: level={level} stage={v.get('stage')} mounted={v.get('mounted')}")
        if pending and level == "0":
            require(not v["mounted"], "stripe published before first verification")
            print("OK RAID 0 awaiting first verified mount")
        elif pending:
            self.api("files?path=/"+name+"/early", b"blocked", (400, 403, 404, 409))
            self.host("delete-plan", 400, name=name)
            print("OK new array unavailable during initial sync")
        print("OK created", name, "on", disks)
        return v

    def remove(self, name):
        plan = self.host("delete-plan", name=name)["plan"]
        require(plan["phrase"].startswith("DELETE "+name+" "), "unexpected removal plan")
        opts = dict(name=name, token=plan["token"], confirm=plan["phrase"])
        self.host("delete", expected=401, **opts)
        try:
            self.host("delete", password=True, **opts)
        except SystemExit:
            print(self.sudo('for d in /dev/vd[a-j]*; do echo "$d"; wipefs --no-act --output TYPE,OFFSET "$d"; done'))
            raise
        require(self.pool(name) is None, "still advertised after removal")

    def ssh_password(self, password):
        # Offer just this guest's current password, once, to the already
        # pinned SSH endpoint. Never expose it in argv, the environment or a file.
        self.live()
        require(self.ssh[-1] == self.user+"@"+LOCAL and self.user != "root", "unknown SSH user")
        args = [self.ssh[0], "-o", "BatchMode=no", "-o", "PreferredAuthentications=password",
                "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", *self.ssh[1:], "id -un"]
        with tempfile.TemporaryDirectory(prefix="ask-") as tmp:
            helper = Path(tmp)/"ask"
            helper.write_text('#!/bin/sh\nIFS= read -r answer <"$0.pipe" || exit 1\nprintf "%s\\n" "$answer"\n')
            helper.chmod(0o700)
            pipe = Path(tmp)/"ask.pipe"
            os.mkfifo(pipe, mode=0o600)
            fd = os.open(pipe, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                os.write(fd, password.encode()+b"\n")
                env = dict(os.environ, SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE="force")
                result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=env,
                                        check=True, timeout=60, text=True)
            finally:
                os.close(fd)
            require(result.stdout.strip() == self.user, "unexpected SSH identity")

    def verify_identity(self):
        def change(shared=False):
            # Exactly eight random ASCII characters. The test only uses a
            # one-time machine and never prints or stores account passwords.
            new = secrets.token_urlsafe(6)
            before = self.cookie
            res = self.api("account", dict(action="password", newPassword=new, shared=shared))
            require(self.cookie != before and not res.get("systemError") and
                    not res["session"].get("pendingSSH"), "credential rotation failed")
            self.csrf = res["session"]["csrf"]
            self.password = new
            return self.api("session").get("separateSSH", False)

        require(not change(), "shared password did not stay in sync")
        require(self.sudo("id -u").strip() == "0", "shared sudo login")
        self.ssh_password(self.password)
        independent = secrets.token_urlsafe(21)
        self.api("system", dict(action="activate", systemPassword=independent, publicKey=self.public_key))
        require(change(), "independent password mode lost")
        require(self.sudo("id -u", independent).strip() == "0", "independent sudo password changed")
        self.ssh_password(independent)
        require(not change(True) and self.sudo("id -u").strip() == "0", "failed to restore shared password")
        self.ssh_password(self.password)
        self.cookie = self.csrf = ""
        self.csrf = self.api("login", dict(user=self.user, password=self.password))["csrf"]
        print("OK eight-character password, sudo sync, separate credential, re-sync, SSH password and key, Web re-login")

    def verify_entrance(self):
        with contextlib.closing(http.client.HTTPConnection(LOCAL, self.http, timeout=10)) as c:
            c.request("GET", "/?not-forwarded=1")
            r = c.getresponse()
            target = r.getheader("Location", "")
            require(r.status == 307 and re.fullmatch(r"https://10\.0\.2\.[0-9]+/", target),
                    "unsafe redirect from HTTP")
        require(self.api("entrance")["port"] == 443, "default port changed")
        first = self.api("entrance", dict(action="try", port=10443))["trialId"]
        self.api("entrance", dict(action="cancel", trialId=first))
        current = self.api("entrance", dict(action="try", port=10443, from443=True))["trialId"]
        require(first != current, "trial identity was reused")
        self.api("entrance", dict(action="cancel", trialId=first), 400)
        self.api("entrance", dict(action="confirm", trialId=first), 400, port=self.alt)
        self.api("entrance", dict(action="confirm", trialId=current), 400)
        target = self.api("entrance", port=self.alt)
        require(target["trial"]["port"] == 10443 and target["reached"] and not self.api("entrance")["reached"],
                "alternate listener not verified")
        self.api("entrance", dict(action="confirm", trialId=current), port=self.alt)

        def correct_banner(port):
            banner = self.sudo("cat /run/issue.d/50-zslm-nas.issue")
            expected = r"https://10\.0\.2\.[0-9]+" + (":"+str(port) if port != 443 else "") + "/"
            return (self.pin.upper() in banner and re.search(expected, banner)
                    and "zslm.org" in banner and "First setup" not in banner)

        wait_for(lambda: correct_banner(10443), "matching alternate HTTPS address and certificate", 60)
        self.api("session", expected=307, raw=True)
        restore = self.api("entrance", dict(action="try", port=443), port=self.alt)["trialId"]
        require(self.api("entrance", dict(action="confirm", trialId=restore))["port"] == 443, "port restore")
        print("OK HTTP redirect, alternate port, listener-bound validation and return to 443")
        wait_for(lambda: correct_banner(443), "restored HTTPS address and certificate", 60)
        print("OK active login address and persistent certificate pin on both ports")
        st = self.api("system")
        require(st["rootLocked"] and st["trustedSources"] and st["timer"] == "active", "system policy")
        schedule = dict(at="02:15", days=["Mon", "Fri"])
        st = self.api("system", dict(action="settings", settings=dict(mode="notify", schedule=schedule)))
        require(st["settings"]["schedule"]["at"] == schedule["at"], "saved maintenance time")
        timer = self.sudo("systemctl show -p TimersCalendar --value zslm-nas-maintain.timer")
        require("02:15:00" in timer and "Mon,Fri" in timer, "systemd timer not applied")
        self.api("system", dict(action="settings", settings=dict(mode="off")))
        control = self.inventory()["diskControls"]
        require(all(d.get("blocked") and not d.get("token") for d in control.values()),
                "non-ATA disks should not allow standby")
        self.host("disk-settings", 400, name="nvme0n1", token="fake", standby={"minutes": 30, "timeout": 15})
        print("OK login banner, system timer, enrolled admin, signed sources and OS disk guard")

    def healthy(self, recovering=False, name="mirror", devices=("vda", "vdb")):
        inv = self.inventory()
        v = next(v for v in inv["volumes"] if v["name"] == name)
        a = next((a for a in inv["arrays"] if a["uuid"] == v["uuid"]), {})
        progress = (a.get("state"), a.get("sync"), a.get("degraded"), v.get("protection"))
        if getattr(self, "_progress", ()) != progress:
            self._progress = progress
            print("MD status", *progress, a.get("disks"))
        if not recovering and (v.get("protection") or not v["mounted"] and v["stage"] != "syncing"):
            raise SystemExit("Unexpected initial withdrawal: "+str(v.get("protection"))+" "+str(inv.get("members")))
        return a if (a.get("degraded") == 0 and a.get("sync") == "idle"
                     and (v["mounted"] or recovering) and a["disks"] == list(devices)) else None

    def sample(self, volume):
        name = "/"+volume+"/keep.txt"
        data = b"verify contents in isolated disposable VM"
        self.api("files?path="+name, data, (200, 201, 204))
        require(self.api("content?path="+name, raw=True) == data, "file readback")
        self.host("delete-plan", 400, name=volume)
        return name, data

    def release_file(self, name):
        tag = self.api("stat?path="+name)["etag"]
        trash = self.api("files", dict(action="trash", path=name, etag=tag))
        self.host("delete-plan", 400, name=name.split("/")[1])
        self.api("files?view=admin", dict(action="purge", id=trash["id"], confirm="PURGE"))

    def detach_checked(self, pool, name, payload):
        require(pool in ("testmd", "singlez", "plain"), "unexpected lab pool")
        before = self.pool(pool)
        self.host("unmount", name=pool)
        require(self.pool(pool)["stage"] == "offline", "manual offline")
        self.api("content?path="+name, expected=(400, 403, 404, 409))
        self.cold_boot()
        require(self.pool(pool)["stage"] == "offline" and not self.pool(pool)["mounted"], "unrequested remount")
        self.host("mount", name=pool)
        require(self.api("content?path="+name, raw=True) == payload, "readback after reattach")
        self.host("unmount", name=pool)
        return before

    def simulate_reinstall(self, pool, name, payload):
        """Simulate losing a single record without reinstalling extra tools."""
        require(pool in ("singlez", "plain"), "expected ext4 or ZFS sample")
        before = self.detach_checked(pool, name, payload)
        self.sudo('test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; '
                  'test ! -e /run/zslm-nas-agent/ready-'+pool+'; '
                  'rmdir /srv/zslm-nas/'+pool+'; '
                  'mv /var/lib/zslm-nas-agent/array-'+pool+'.json /run/test-lost-'+pool+'.json')
        self.reclaim(pool, name, payload, before)

    def reclaim(self, pool, name, payload, before):
        if pool == "testmd":
            # The freshly installed OS should see an already assembled MD
            # array, but must not publish its filesystem before adoption.
            def unclaimed_md():
                require(not self.pool(pool), "unexpected automatic adoption of an unregistered pool")
                return next((a for a in (self.inventory().get("arrays") or []) if
                             a.get("uuid") == before["uuid"] and a.get("sync") == "idle" and
                             a.get("degraded") == 0 and a.get("state") in ("read-auto", "active", "active-idle", "clean")), None)
            array = wait_for(unclaimed_md, "unregistered three-disk RAID5 after cold boot", 90)
            print("OK unregistered RAID5 after cold boot", array["device"], array["state"], flush=True)
        candidates = self.host("discover").get("found", [])
        candidate = next((v for v in candidates if v["name"] == pool), {})
        require(candidate.get("token"), "undetected existing pool: "+str(candidates)[:1200])
        require(not self.pool(pool) and self.sudo("test ! -d /srv/zslm-nas/"+pool) == "", "scan modified pool")
        self.host("adopt", expected=400, name=pool, token="stale")
        if self.ui_dir is not None:
            self.browser_view("adopt", pool=pool, identity=before.get("uuid") or before["fsid"])
        else:
            self.host("adopt", name=pool, token=candidate["token"])
        current = self.pool(pool)
        require(current["mounted"] and current.get("uuid") == before.get("uuid") and
                current["fsid"] == before["fsid"] and current["level"] == before["level"], "pool identity changed")
        require(self.api("content?path="+name, raw=True) == payload, "readback after import")
        print("OK manual detach, offline cold boot, mount, rediscovery and adoption", pool)

    def make_original(self):
        disks = ["vda", "vdb", "vdc"]
        self.create("testmd", "5", disks)
        wait_for(lambda: self.healthy(name="testmd", devices=disks), "first RAID5 sync", 5400)
        name, data = self.sample("testmd")
        return name, data, self.detach_checked("testmd", name, data)

    def test_rebuild(self, original):
        disks = ["vda", "vdb", "vdc"]
        self.reclaim("testmd", *original)
        p = self.host("destroy-plan", name="testmd")["plan"]
        require(p["phrase"].startswith("DESTROY testmd "), "weak destroy plan")
        opts = dict(name="testmd", token=p["token"], confirm=p["phrase"])
        self.host("destroy", expected=401, **opts)
        if self.ui_dir is not None:
            self.browser_view("destroy", pool="testmd", identity=self.pool("testmd")["uuid"])
        else:
            self.host("destroy", password=True, **opts)
        def released():
            inv = self.inventory()
            return len([d for d in inv["disks"] if d["name"] in disks and d.get("reusable") and not d.get("blocked")]) == 3
        wait_for(released, "released disks")
        self.create("plain", "single", ["vda"])
        name, data = self.sample("plain")
        self.simulate_reinstall("plain", name, data)
        self.release_file(name)
        self.remove("plain")
        wait_for(released, "reusable single")
        self.check_drain_and_reuse()
        wait_for(released, "reusable after stale signature")
        self.create("rebuilt", "5", disks)
        wait_for(lambda: self.healthy(name="rebuilt", devices=disks), "rebuilt sync", 5400)
        name, _ = self.sample("rebuilt")
        self.release_file(name)
        self.remove("rebuilt")
        print("PASS  rediscovered existing RAID5 and ext4, confirmed destroy and same-disk RAID5 rebuild")

    def check_drain_and_reuse(self):
        # This file exists only on vda of the pinned guest. Verify all
        # identities again before simulating a stale ext4 UUID.
        self.create("plain", "single", ["vda"])
        original, payload = self.sample("plain")
        identity = self.pool("plain")["fsid"]
        progress = self.api("uploads", dict(action="begin", path="/plain/unfinished", size=17))
        self.host("unmount", 400, name="plain")
        self.host("reclaim-plan", 400, name="plain", disks=["vda"])
        check = self.host("force-unmount-plan", name="plain")["plan"]
        self.host("force-unmount", 400, name="plain", token=check["token"], confirm="incorrect")
        require(self.api("uploads?id="+progress["id"])["id"] == progress["id"], "preview discarded upload")
        if self.ui_dir is not None:
            self.browser_view("drain", pool="plain", identity=identity)
        else:
            check = self.host("force-unmount-plan", name="plain")["plan"]
            self.host("force-unmount", name="plain", token=check["token"], confirm=check["phrase"])
        require(self.pool("plain")["stage"] == "offline", "forced detach did not finish")
        self.api("uploads?id="+progress["id"], expected=(400, 403, 404, 409))
        self.host("mount", name="plain")
        require(self.api("content?path="+original, raw=True) == payload, "committed file lost in drain")
        self.host("unmount", name="plain")
        require(re.fullmatch("[0-9a-f-]{36}", identity), "unexpected sample identity")
        self.sudo(r"""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
test "$(lsblk -dn -o SERIAL /dev/vda)" = ZSLMNAS-DATA-1
test ! -e /run/zslm-nas-agent/ready-plain
test -z "$(lsblk -n -o MOUNTPOINTS /dev/vda)"
test "$(blkid -p -s TYPE -o value /dev/vda)" = ext4
test "$(blkid -p -s UUID -o value /dev/vda)" = """+identity+r"""
tune2fs -U random /dev/vda >/dev/null
udevadm trigger --action=change /sys/class/block/vda
udevadm settle --timeout=20
""")
        self.host("mount", 400, name="plain")
        self.host("reclaim-plan", 400, name="plain", disks=["vdb"])
        check = self.host("reclaim-plan", name="plain", disks=["vda"])["plan"]
        args = dict(name="plain", disks=["vda"], token=check["token"], confirm=check["phrase"])
        self.host("reclaim", 401, **args)
        if self.ui_dir is not None:
            self.browser_view("reuse", pool="plain", identity=identity)
        else:
            self.host("reclaim", password=True, **args)
        require(not self.pool("plain"), "offline volume still registered")
        print("PASS  pending upload blocks normal detach, forced drain, stale UUID refusal and offline disk reuse")

    def offline_check(self, pool, damaged=False):
        v = self.pool(pool)
        self.host("fs-check", 400, name=pool, token=v["labelTag"])
        self.host("unmount", name=pool)
        v = self.pool(pool)
        if damaged:
            # Only a private QEMU scratch image. Change one redundant counter.
            require(pool == "plain" and v["stage"] == "offline" and not v.get("active")
                    and v["disks"][0]["serial"] == "ZSLMNAS-DATA-1", "unexpected scratch disk")
            self.sudo('test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; '
                      'test "$(lsblk -dn -o SERIAL /dev/vda)" = ZSLMNAS-DATA-1; '
                      'test "$(lsblk -dn -o FSTYPE /dev/vda)" = ext4; '
                      'test -z "$(lsblk -no MOUNTPOINTS /dev/vda)" ; '
                      'test -z "$(ls /sys/class/block/vda/holders)"; '
                      'debugfs -w -R "set_super_value free_blocks_count 1" /dev/vda')
        def complete(job, state):
            def check():
                result = self.api("host?op=fs-result&name="+pool)["fsResult"]
                require(result.get("id") == job["id"], "offline report switched jobs")
                if result["status"] in ("queued", "checking", "repairing", "verifying"):
                    return False
                require(result["status"] == state and result.get("text") and result["ended"],
                        "offline job %s: %s" % (result["status"], result.get("text","")[-500:]))
                return result
            result = wait_for(check, "offline filesystem check", 180)
            require(not self.pool(pool).get("mounted"), "offline check published the volume")
            summary = self.inventory()["fsChecks"][pool]
            require(not summary.get("text") and summary["status"] == state, "incorrect offline report")
            return result["id"]
        self.host("fs-check", 400, name=pool, token="stale")
        job = self.host("fs-check", name=pool, token=v["labelTag"])["fsResult"]
        token = complete(job, "damaged" if damaged else "clean")
        self.host("fs-repair", 401, name=pool, token=token)
        self.host("fs-repair", 400, password=True, name=pool, token="expired")
        if damaged:
            self.host("mount", 400, name=pool)
            if self.ui_dir is not None:
                self.browser_view("repair", pool=pool, identity=v["fsid"])
                job = self.api("host?op=fs-result&name="+pool)["fsResult"]
                require(job["id"] != token and job["repair"], "offline repair did not start")
            else:
                job = self.host("fs-repair", password=True, name=pool, token=token)["fsResult"]
            complete(job, "clean")
        self.host("fs-repair", 400, password=True, name=pool, token=token)
        self.host("mount", name=pool)
        print("OK offline", v.get("filesystem","ext4"), pool, "repair and recheck" if damaged else "read-only")

    def delayed_single(self, filesystem, **options):
        # Delay the filesystem notification for one disposable disk, leaving
        # all other devices, the real superblock and all identities intact.
        self.sudo(r"""
test "$(lsblk -dn -o SERIAL /dev/vda)" = ZSLMNAS-DATA-1
udevadm settle --timeout=15
mkdir -p /run/udev/rules.d
rule=/run/udev/rules.d/58-zslm-lab-delay.rules
set -C
echo 'SUBSYSTEM=="block", KERNEL=="vda", ACTION=="change", PROGRAM=="/usr/bin/sleep 1", ENV{ZSLM_LAB_CHANGE}="delayed"' >"$rule"
udevadm control --reload
""")
        try:
            result = self.create("plain", "single", ["vda"], filesystem=filesystem, **options)
        finally:
            state = self.sudo(r"""
udevadm settle --timeout=15
udevadm info -q property -n /dev/vda | grep -E '^(ZSLM_LAB_CHANGE|ID_FS_TYPE)=' || :
unlink /run/udev/rules.d/58-zslm-lab-delay.rules
udevadm control --reload
""")
            print("Observed after device notification:", state.splitlines())
        require("ZSLM_LAB_CHANGE=delayed" in state and "ID_FS_TYPE="+filesystem in state,
                "delayed disk event was not exercised")
        return result

    def test_xfs(self):
        require(self.inventory()["features"].get("xfs"), "XFS utilities not available in standard image")
        first = self.delayed_single("xfs", displayName="家庭归档")
        require(first.get("displayName") == "家庭归档" and first.get("filesystem") == "xfs", "XFS or display label")
        self.host("pool-label", 400, name="plain", displayName="照片同步", token="stale")
        self.host("pool-label", name="plain", displayName="家庭归档（照片）", token=first["labelTag"])
        require(self.pool("plain")["fsid"] == first["fsid"], "label edit changed identity")
        name, payload = self.sample("plain")
        require(self.sudo("findmnt -n -o FSTYPE /srv/zslm-nas/plain").strip() == "xfs", "unexpected kernel filesystem")
        self.offline_check("plain")
        self.simulate_reinstall("plain", name, payload)
        require(self.pool("plain")["filesystem"] == "xfs", "observed type lost during import")
        self.release_file(name)
        self.remove("plain")
        self.create("testmd", "1", ["vda", "vdb"], filesystem="xfs")
        wait_for(lambda: self.healthy(name="testmd"), "XFS RAID1 sync", 240)
        name, payload = self.sample("testmd")
        self.cold_boot()
        self.offline_check("testmd")
        require(self.pool("testmd")["filesystem"] == "xfs" and self.api("content?path="+name, raw=True) == payload,
                "XFS on MD data changed across reboot")
        self.release_file(name)
        self.remove("testmd")
        self.delayed_single("ext4")
        name, payload = self.sample("plain")
        self.offline_check("plain", damaged=True)
        require(self.api("content?path="+name, raw=True) == payload, "ext4 data after offline repair")
        self.release_file(name)
        self.remove("plain")
        print("PASS  XFS single disk, Chinese label, offline checks, adoption, RAID1, reboot and ext4 repair")

    def test_md(self, level, count):
        devices = ["vd"+c for c in "abcd"[:count]]
        self.create("testmd", level, devices)
        a = wait_for(lambda: self.healthy(name="testmd", devices=devices), "initial sync", 5400)
        require(a["level"] == "raid"+level, "wrong array level")
        name, _ = self.sample("testmd")
        self.release_file(name)
        self.remove("testmd")
        print("PASS  RAID", level, "publication, readback and empty removal" if level == "0" else
              "initial sync, publication, readback and empty removal")

    def cold_boot(self, missing=0):
        boot_id = "cat /proc/sys/kernel/random/boot_id"
        old = self.sudo(boot_id)
        self.child = self.power_cycle(missing)
        self.login()
        require(self.sudo(boot_id) != old, "boot ID unchanged")

    def boot_again(self, protected):
        before = self.pool("mirror")
        require(bool(before.get("protection")) == protected, "unexpected protection before shutdown")
        self.cold_boot()
        if not protected:
            wait_for(lambda: self.pool("mirror").get("mounted"), "mirror after boot", 180)
        v = self.pool("mirror")
        for key in ("uuid", "fsid", "level", "protection"):
            require(before.get(key) == v.get(key), "saved mirror "+key+" changed after boot")
        if protected:
            require(not v["mounted"], "protected mirror automatically published on boot")
            self.sudo("test ! -e /run/zslm-nas-agent/ready-mirror")
            self.api("files?path=/mirror/unsafe", b"blocked", (400, 403, 404, 409))
            print("OK cold boot preserved protection and refused writes to a repaired mirror")
        else:
            print("OK cold boot restored healthy mirror and matched both GUIDs")

    def replacement(self, name, data, zfs=False, missing=False):
        def status():
            result = self.api("host?op=recovery-status&name=mirror")["recovery"]
            step = result["step"]
            if getattr(self, "_last_step", "") != step:
                print("OK recovery step", step, result["detail"], flush=True)
                self._last_step = step
            return result

        def step(wanted):
            result = status()
            if result["step"] == "working":
                return None
            require(result["step"] == wanted, "expected "+wanted+" got "+result["step"])
            return result

        if missing:
            self.cold_boot(missing=2)
            self.sudo('test ! -e /run/zslm-nas-agent/ready-mirror; '
                      'test "$(lsblk -dn -o SERIAL /dev/vda)" = ZSLMNAS-DATA-1; '
                      'test "$(lsblk -dn -o SERIAL /dev/vdb)" = ZSLMNAS-DATA-3; '
                      'test ! -b /dev/vdc')
            require(self.pool("mirror").get("protection"), "missing member after restart was made writable")
            check = status()
            if check["step"] == "open":
                self.host("recovery-open", 400, name="mirror", token="stale")
                self.host("recovery-open", name="mirror", token=check["token"])
            print("OK missing member at boot, replacement serial moved from vdc to vdb")
        got = step("select")
        target = "vdb" if missing else "vdc"
        require(got["failed"]["serial"] == "ZSLMNAS-DATA-2" and
                any(d["serial"] == "ZSLMNAS-DATA-3" and d["name"] == target for d in got["candidates"]),
                "incorrect replacement candidates")
        for disk in ("vda", "vdc" if missing else "vdb", "nvme0n1"):
            self.host("replace-plan", 400, name="mirror", disks=[disk])
        plan = self.host("replace-plan", name="mirror", disks=[target])["recovery"]
        opts = dict(name="mirror", token=plan["token"], disks=[target])
        self.host("replace", 401, **opts)
        self.host("replace", 400, password=True, **dict(opts, token="stale"))
        if self.ui_dir is not None:
            self.browser_view("replace", pool="mirror", identity=self.pool("mirror")["uuid"])
        else:
            self.host("replace", password=True, **opts)
        self.host("replace", 400, password=True, **opts)
        self.host("mount", 400, name="mirror")
        self.api("files?path=/mirror/pending", b"blocked", (400, 403, 404, 409))
        wait_for(lambda: step("verify"), "recovering array", 900)
        self.boot_again(protected=True)
        if zfs:
            opened = step("open")
            self.host("recovery-open", name="mirror", token=opened["token"])
        checked = wait_for(lambda: step("verify"), "unpublished replacement after boot", 180)
        self.host("recovery-check", 400, name="mirror", token="stale")
        self.host("recovery-check", name="mirror", token=checked["token"])
        wait_for(lambda: step("ready"), "post-rebuild consistency check", 900)
        self.api("files?path=/mirror/pending", b"blocked", (400, 403, 404, 409))
        if self.ui_dir is not None:
            self.browser_view("restore", pool="mirror", identity=self.pool("mirror")["uuid"])
        else:
            self.host("mount", name="mirror")
        final = self.pool("mirror")
        require(final["mounted"] and not final.get("protection") and not final.get("replacement") and
                sorted(d["serial"] for d in final["disks"]) == ["ZSLMNAS-DATA-1", "ZSLMNAS-DATA-3"],
                "the verified set did not replace the original registration")
        require(self.api("content?path="+name, raw=True) == data, "replacement lost data")
        self.release_file(name)
        self.remove("mirror")
        print("PASS  real "+("OpenZFS" if zfs else "MD")+" failed member replacement, replay refusal, reboot, verification and readback")

    def test_raid(self, replace=False, missing=False):
        self.create("mirror", "1", ["vda", "vdb"])
        a = wait_for(self.healthy, "RAID resync", 1800)
        name, data = self.sample("mirror")
        key = dict(name="mirror", token=a["uuid"])
        self.host("pool-maintenance", 400, name="mirror", token="old", action="check")
        self.host("pool-maintenance", 400, action="repair", confirm="REPAIR mirror", **key)
        self.host("pool-maintenance", action="check", **key)
        checked = wait_for(self.healthy, "MD consistency check", 1800)
        require(checked["mismatch"] == 0 and self.api("content?path="+name, raw=True) == data,
                "MD consistency check affected data or reported inconsistent sectors")
        print("OK live MD check, stale UUID and unauthorized repair rejected")
        dev = a["device"]
        require(re.fullmatch(r"md[0-9]+", dev) and re.fullmatch(r"[0-9a-f-]{36}", a["uuid"]),
                "unexpected array identity")
        # A second, in-guest guard checks both the array UUID and virtual
        # serials immediately before fault injection and recovery.
        guard = (f'test "$(cat /sys/block/{dev}/md/uuid)" = {a["uuid"]}; '
                 'test "$(lsblk -dn -o SERIAL /dev/vda)" = ZSLMNAS-DATA-1; '
                 'test "$(lsblk -dn -o SERIAL /dev/vdb)" = ZSLMNAS-DATA-2; '
                 'test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; ')
        self.sudo(guard+f'test -e /sys/block/{dev}/slaves/vdb; '
                  f'/usr/sbin/mdadm --manage /dev/{dev} --fail /dev/vdb')
        wait_for(lambda: self.pool("mirror").get("protection"), "persistent degradation protection", 90)
        self.host("pool-maintenance", 400, action="check", **key)
        require(not self.pool("mirror")["mounted"], "degraded pool still public")
        self.api("files?path=/mirror/unsafe", b"blocked", (400, 403, 404, 409))
        self.host("mount", 400, name="mirror")
        self.sudo(guard+'test ! -e /run/zslm-nas-agent/ready-mirror; '
                  'findmnt -n -o OPTIONS --mountpoint /srv/zslm-nas/mirror | grep -Eq "(^|,)ro(,|$)"')
        wait_for(lambda: any("保护" in msg["title"] and "mirror" in msg["title"]
                             for msg in self.api("overview")["alerts"]), "health notification")
        print("OK simulated member failure, kernel read-only remount, write refusal and alert")
        if replace:
            self.replacement(name, data, missing=missing)
            return
        # An explicit --fail may make the old metadata ineligible for
        # --re-add. --add can rebuild the same lab disk from the live copy.
        self.sudo(guard+f'test "$(cat /sys/block/{dev}/md/degraded)" = 1; '
                  f'test -e /sys/block/{dev}/slaves/vda; '
                  f'/usr/sbin/mdadm --manage /dev/{dev} --remove /dev/vdb; '+guard+
                  f'test ! -e /sys/block/{dev}/slaves/vdb; '
                  f'/usr/sbin/mdadm --manage /dev/{dev} --add /dev/vdb')
        wait_for(lambda: self.healthy(True), "member resynchronization", 1800)
        require(self.pool("mirror").get("protection"), "resumed without administrator")
        self.boot_again(protected=True)
        wait_for(lambda: self.healthy(True), "healthy MD after restart", 180)
        self.host("mount", name="mirror")
        require(self.api("content?path="+name, raw=True) == data, "recovery lost data")
        self.release_file(name)
        self.remove("mirror")
        print("OK verified recovery, explicit re-publication and empty RAID removal")

    def transfer_archive(self, archive, manifest):
        """Only use entries verified by the Debian keyring, twice.

        Transfer as a normal user. The test VM's own apt-get validates the
        original InRelease and package hashes again. This temporary file
        source never becomes part of the release or production API.
        """
        self.live()
        with open(manifest, "rb") as src:
            records = src.readlines()
        names = [line[66:].rstrip(b"\n") for line in records]
        require(all(re.fullmatch(rb"(pool|dists)/[a-zA-Z0-9_+./~-]+", n) and b".." not in n.split(b"/")
                    for n in names), "invalid mirror manifest")
        with tempfile.TemporaryFile() as files:
            files.write(b"\0".join(names)+b"\0")
            files.seek(0)
            with subprocess.Popen(["tar", "--no-recursion", "-cf", "-", "--null",
                                   "--verbatim-files-from", "-T", "-"], cwd=archive,
                                  stdin=files, stdout=subprocess.PIPE) as pack:
                subprocess.run([*self.ssh, "set -e; mkdir -m 755 /var/tmp/zslm-nas-archive; "
                                "cd /var/tmp/zslm-nas-archive; tar --no-same-owner -xf -; "
                                "chmod -R a+rX /var/tmp/zslm-nas-archive"],
                               stdin=pack.stdout, check=True, timeout=1200)
                require(pack.wait(30) == 0, "archive transfer error")
        self.live()

    def packages(self, archive, manifest, binary, zfs=False, web=False):
        self.transfer_archive(archive, manifest)
        with binary.open("rb") as src:
            digest = hashlib.file_digest(src, "sha256").hexdigest()
            src.seek(0)
            subprocess.run([*self.ssh, "umask 077; set -C; cat >aptlab"], stdin=src, check=True, timeout=240)
        self.live()
        if web:
            runpy.run_path(str(LAB/"web_maintenance.py"))["test"](self, digest, zfs, require, wait_for)
            return
        script = ('set -eu; test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; '
                  'dir=$(mktemp -d /root/zslmnas-apt-XXXXXXXX); install -m 700 aptlab "$dir/zslm-nas-apt-check"; cd "$dir"; '
                  'echo "'+digest+'  zslm-nas-apt-check" | sha256sum -c -; '
                  'export ZSLMNAS_GUEST_APT=disposable; '+
                  ('export ZSLMNAS_APT_SUITE=zfs; ' if zfs else '')+
                  './zslm-nas-apt-check -test.run "^TestSignedGuestPackage$" -test.v -test.timeout=150m')
        subprocess.run([*self.ssh, "sudo -Sk -p '' /bin/sh -ec "+shlex.quote(script)],
                       input=self.password+"\n", text=True, check=True, timeout=9300)
        self.login()
        inventory = self.api("system?view=packages")
        names = {p.get("name", "").split(":")[0] for p in inventory["items"] if p.get("version")}
        expected = {"linux-headers-amd64", "zfsutils-linux", "zfs-dkms"} if zfs else {"make"}
        require(names >= expected, "guest package inventory missing selected packages")
        print("PASS  signed package lifecycle and Web inventory")

    def degraded_zfs(self, guard, name, data):
        # This verified virtual mirror is the only test using vda/vdb.
        # Never accept an arbitrary disk path from zpool output.
        guard += """test "$(lsblk -dn -o SERIAL /dev/vda)" = ZSLMNAS-DATA-1
test "$(lsblk -dn -o SERIAL /dev/vdb)" = ZSLMNAS-DATA-2
leaf=$(zpool status -LP zslm_mirror | awk '$1=="/dev/vdb" || $1=="/dev/vdb1" {print $1}')
case "$leaf" in /dev/vdb|/dev/vdb1) ;; *) exit 1;; esac
"""
        self.sudo(guard+"""test "$(zpool get -H -o value health zslm_mirror)" = ONLINE
zpool offline -t zslm_mirror "$leaf"
test "$(zpool get -H -o value health zslm_mirror)" = DEGRADED
""")
        wait_for(lambda: self.pool("mirror").get("protection"), "degraded ZFS protection")
        require(not self.pool("mirror")["mounted"], "degraded ZFS still published")
        self.api("files?path=/mirror/unsafe", b"blocked", (400, 403, 404, 409))
        self.host("mount", 400, name="mirror")
        self.host("delete-plan", 400, name="mirror")
        self.sudo(guard+"""test ! -e /run/zslm-nas-agent/ready-mirror
findmnt -n -o OPTIONS --mountpoint /srv/zslm-nas/mirror | grep -Eq '(^|,)ro(,|$)'
""")
        wait_for(lambda: any("保护" in a["title"] and "mirror" in a["title"]
                             for a in self.api("overview")["alerts"]), "ZFS protection alert")
        print("OK degraded ZFS, publication revoked, kernel read-only, write refusal and alert")
        self.sudo(guard+"""test "$(zpool get -H -o value health zslm_mirror)" = DEGRADED
zpool online zslm_mirror "$leaf"
zpool wait -t resilver zslm_mirror
test "$(zpool get -H -o value health zslm_mirror)" = ONLINE
""")
        require(self.pool("mirror").get("protection"), "ZFS resumed without administrator")
        self.boot_again(protected=True)
        self.sudo('test -d /sys/module/zfs; if zpool list -H -o name | grep -qx zslm_mirror; then exit 1; fi')
        self.host("mount", name="mirror")
        require(self.api("content?path="+name, raw=True) == data, "ZFS recovery lost data")
        print("OK online ZFS member, resilver, manual recovery and readback")

    def test_standby(self):
        wait_for(lambda: not self.inventory()["health"]["running"], "initial SMART sampling")
        info = self.inventory()
        disk = next(x for x in info["disks"] if x.get("serial") == "ZSLMNAS-DATA-1")
        system = next(x for x in info["disks"] if x.get("serial") == "ZSLMNAS-QEMU-01")
        rules = info["diskControls"]
        control = rules[disk["name"]]
        require(disk.get("ata") and disk.get("rotational") and control.get("token"),
                "missing SATA support on emulated disk: "+str(control))
        require(not rules[system["name"]].get("token"), "boot drive exposed")
        name = disk["name"]
        key = dict(name=name, token=control["token"])
        policy = dict(minutes=5, timeout=15)
        self.host("disk-settings", 400, name=system["name"], token=control["token"], standby=policy)
        self.host("disk-settings", 400, name=name, token="stale", standby=policy)
        self.host("disk-settings", 400, **key, standby=dict(minutes=21, timeout=15))
        self.host("disk-test", 400, **key, action="unknown")
        result = self.host("disk-settings", (200, 400), **key, standby=policy)
        if result.get("error"):
            require("硬盘拒绝命令" in result["error"] and not self.inventory()["diskControls"][name].get("policy"),
                    "unexpected standby request failure: "+result["error"])
            print("OK system/identity/time guards, emulated firmware rejected timer, no false saved policy")
            return
        require(self.inventory()["diskControls"][name]["policy"] == policy, "standby not saved")
        self.cold_boot()

        def applied():
            current = self.inventory()
            device = next(x for x in current["disks"] if x.get("serial") == "ZSLMNAS-DATA-1")
            c = current["diskControls"][device["name"]]
            return c.get("policy") == policy and "命令已接受" in c.get("status", "") and not current["health"]["running"]

        wait_for(applied, "reapplied ATA policy", 140)
        key["token"] = self.inventory()["diskControls"][name]["token"]
        self.host("disk-settings", **key, standby=dict(minutes=0, timeout=10))
        require(self.inventory()["diskControls"][name]["policy"]["minutes"] == 0, "disable failed")
        print("PASS  emulated SATA timer, blocked boot disk and stale identity, cold boot and disable")

    def check_zfs_units(self):
        # A successful apt exit alone does not prove the distribution's
        # initial service startup was recovered after module compilation.
        failed = self.sudo("systemctl list-units --failed --no-legend --no-pager 'zfs*'").strip()
        require(not failed, "ZFS units still failed after module activation: "+failed[:400])
        print("OK no failed ZFS units after module activation", flush=True)

    def test_zfs(self, archive, manifest, binary, web=False, containers=False):
        print("Building OpenZFS through the review and maintenance engine in the VM. DKMS may be slow.", flush=True)
        self.packages(archive, manifest, binary, zfs=True, web=web)
        # Debian may configure zfsutils-linux and try to load the module
        # before DKMS has built it. Check the post-install retry independently.
        # A fresh boot must work through the stock loader, without using
        # modprobe or a ZFS command to make this test pass.
        f = self.inventory()["features"]
        require(f.get("zfsTools") and not f.get("zfsBlocked"), "ZFS tools or import policy unavailable")
        require(f.get("zfs") and f.get("zfsModule"), "OpenZFS did not activate after the DKMS build")
        self.sudo('test -d /sys/module/zfs; systemctl is-active --quiet zfs-load-module.service')
        module = self.sudo('test -d "/lib/modules/$(uname -r)/build"; '
                           'test "$(readlink /etc/systemd/system-generators/zfs-mount-generator)" = /dev/null; '
                           'systemctl is-enabled --quiet zfs-load-module.service; modinfo -F version zfs').strip()
        require(re.fullmatch(r"[A-Za-z0-9+.:~_-]{1,128}", module), "missing ZFS module for installed kernel")
        self.check_zfs_units()
        print("OK ZFS module on disk", module, "loaded before reboot", bool(f.get("zfsModule")), flush=True)
        self.cold_boot()
        wait_for(lambda: self.inventory()["features"].get("zfsModule"), "Debian ZFS loader", 120)
        f = self.inventory()["features"]
        require(f.get("zfs") and f.get("zfsTools") and not f.get("zfsBlocked"),
                "OpenZFS not ready after reboot")
        self.sudo('test -d /sys/module/zfs; systemctl is-active --quiet zfs-load-module.service; '
                  'test "$(readlink /etc/systemd/system-generators/zfs-mount-generator)" = /dev/null; zpool version')
        self.check_zfs_units()
        print("OK cold boot loaded OpenZFS and retained import controls")
        v = self.create("mirror", "zfs-mirror", ["vda", "vdb"])
        name, data = self.sample("mirror")
        require(v["uuid"].isdigit() and v["fsid"].isdigit(), "invalid saved GUID")
        guard = ('test "$(zpool get -H -p -o value guid zslm_mirror)" = '+v["uuid"]+'; '
                 'test "$(zfs get -H -p -o value guid zslm_mirror)" = '+v["fsid"]+'; ')
        wait_for(lambda: self.inventory()["maintenance"]["mirror"].get("action") == "scrub",
                 "eligible healthy ZFS pool", 100)
        self.host("pool-maintenance", 400, name="mirror", token="stale", action="scrub")
        self.host("pool-maintenance", name="mirror", token=v["uuid"], action="scrub")
        self.sudo(guard+"zpool wait -t scrub zslm_mirror; LC_ALL=C zpool status zslm_mirror | grep -q 'scrub repaired'")
        require(self.api("content?path="+name, raw=True) == data, "corruption during scrub")
        print("OK validated ZFS scrub, verified current GUID and readback")
        self.sudo(guard+"systemctl stop zslm-nas-agent; umount /srv/zslm-nas/mirror; "
                  """zpool export zslm_mirror
for unit in zfs-import-cache zfs-import-scan zfs-mount zfs-share; do
    systemctl start "$unit.service"
    test "$(systemctl show -p ConditionResult --value "$unit.service")" = no
    test "$(systemctl show -p ActiveState --value "$unit.service")" = inactive
done
if zpool list -H -o name | grep -qx zslm_mirror; then exit 1; fi
systemctl start zslm-nas-agent
"""
                  # Type=simple can return before bind(2). Wait for a new listening socket.
                  'tries=0; until test -S /run/zslm-nas-agent/control.sock; do '
                  'systemctl is-active --quiet zslm-nas-agent; tries=$((tries+1)); '
                  'test "$tries" -le 60; sleep 1; done')
        print("OK automatic pool imports, mounts and sharing skipped, agent socket restored")
        wait_for(lambda: self.pool("mirror").get("mounted"), "restricted import by pool GUID", 180)
        require(self.api("content?path="+name, raw=True) == data, "ZFS readback after import")
        self.boot_again(protected=False)
        self.sudo(guard+'test -d /sys/module/zfs; '
                  'test "$(systemctl show -p ConditionResult --value zfs-import-scan.service)" = no')
        require(self.api("content?path="+name, raw=True) == data, "ZFS readback after cold boot")
        self.degraded_zfs(guard, name, data)
        self.release_file(name)
        self.sudo(guard+"zfs snapshot zslm_mirror@lab")
        self.host("delete-plan", 400, name="mirror")
        self.host("destroy-plan", 400, name="mirror")
        self.host("unmount", name="mirror")
        require(not self.pool("mirror")["mounted"], "snapshot blocked safe detach")
        self.host("mount", name="mirror")
        self.sudo(guard+"zfs list -H -t snapshot zslm_mirror@lab; zfs destroy zslm_mirror@lab")
        self.remove("mirror")
        print("OK OpenZFS mirror, offline import, GUID identity and snapshot guard")
        for pool, level, letters in (("singlez", "zfs", "c"), ("parity", "zfs-raidz1", "cde"),
                                     ("double", "zfs-raidz2", "bcde"),
                                     ("stripe", "zfs-stripe", "abc"), ("triple", "zfs-mirror", "abc"),
                                     ("minone", "zfs-raidz1", "ab"), ("mintwo", "zfs-raidz2", "abc"),
                                     ("minthree", "zfs-raidz3", "abcd"), ("three", "zfs-raidz3", "abcde")):
            self.create(pool, level, ["vd"+c for c in letters])
            name, data = self.sample(pool)
            if pool == "singlez":
                self.simulate_reinstall(pool, name, data)
                if containers:
                    runpy.run_path(str(LAB/"components_lab.py"))["test_zfs_library"](self, binary.parent, require)
            else:
                self.host("unmount", name=pool)
                require(self.pool(pool)["stage"] == "offline", "ZFS manual export")
                self.host("mount", name=pool)
                require(self.api("content?path="+name, raw=True) == data, "ZFS import changed data")
            self.release_file(name)
            self.remove(pool)
            print("OK readback and empty removal", level)
        self.create("reusez", "zfs-raidz1", ["vda", "vdb", "vdc"])
        self.remove("reusez")
        self.create("mirror", "zfs-mirror", ["vda", "vdb"])
        name, data = self.sample("mirror")
        self.sudo("""test "$(lsblk -dn -o SERIAL /dev/vda)" = ZSLMNAS-DATA-1
test "$(lsblk -dn -o SERIAL /dev/vdb)" = ZSLMNAS-DATA-2
test "$(lsblk -dn -o SERIAL /dev/vdc)" = ZSLMNAS-DATA-3
test "$(zpool get -H -o value health zslm_mirror)" = ONLINE
zpool offline zslm_mirror /dev/vdb1
zpool status -LP zslm_mirror
zpool status -g zslm_mirror""")
        wait_for(lambda: self.pool("mirror").get("protection"), "protected ZFS for replacement", 90)
        self.replacement(name, data, zfs=True)
        print("PASS  OpenZFS single, stripe, 2/3-way mirror, RAIDZ1/2/3, minimum widths, reimport and reuse")

    def run(self):
        self.verify_entrance()
        self.verify_identity()
        readiness = lambda: not self.inventory()["health"]["running"]
        wait_for(readiness, "first health scan")
        self.host("smart-settings", health=dict(interval=12, temperature=56, wake=False))
        self.host("smart-scan")
        wait_for(readiness, "manual health scan")
        health = self.inventory()["health"]
        require(health["policy"]["interval"] == 12 and len(health["readings"]) >= 3,
                "SMART policy or samples not available")
        print("OK SMART scheduling and explicit sample on virtual media")
        self.create("archive", "single", ["vdc"])
        name, _ = self.sample("archive")
        self.release_file(name)
        self.remove("archive")
        print("OK empty ext4 removal, active file and recycle bin guards")
        self.test_raid()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("image_sha")
    parser.add_argument("--candidate-deb", nargs=2, metavar=("LOCAL_FILE", "SHA256"),
                        help="upgrade this disposable VM with a trusted local build before testing")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--program", nargs=2, metavar=("NEW_INSTALLER","SHA256"), help="signed offline program update via browser-test.sh")
    mode.add_argument("--lifecycle", action="store_true", help="check stopped upgrade, remove and reinstall with --candidate-deb")
    mode.add_argument("--ups-mirror", type=Path, help="signed --infrastructure-lab NUT telemetry and a real UPS shutdown in QEMU")
    mode.add_argument("--interfaces", action="store_true", help="real systemd-networkd trials and rollback on a QEMU NIC")
    mode.add_argument("--firewall", action="store_true", help="isolated nftables, HTTPS trial, SSH and reboot protections")
    mode.add_argument("--hardware", action="store_true", help="real libvirt install, edit, attach, protect, detach and remove media")
    mode.add_argument("--link-probe", nargs=2, metavar=("ISO", "SHA256"), help="real DHCP and TCP/UDP through a diskless libvirt guest")
    mode.add_argument("--nested", nargs=2, metavar=("ISO", "SHA256"), help="install the local ISO through Web VNC in libvirt")
    parser.add_argument("--reference", type=Path, help="installer --preview directory for --nested")
    mode.add_argument("--rebuild", action="store_true", help="replace the QEMU OS disk, adopt and reuse the same three virtual disks")
    mode.add_argument("--standby", action="store_true", help="check standby commands against an emulated SATA drive")
    mode.add_argument("--sftp", action="store_true", help="verify isolated SFTP with stock OpenSSH and disposable keys")
    mode.add_argument("--availability", action="store_true", help="check console, certificate repair, web reboot and direct SSH login")
    mode.add_argument("--autotask", type=Path, help="exercise the reviewed AutoTask Linux amd64 archive in the guest")
    mode.add_argument("--privacy", action="store_true", help="check account desktops, folder rules and private trash across boot")
    mode.add_argument("--applications", action="store_true", help="check scoped workers, reports and revocation after cold boot")
    mode.add_argument("--accounts", action="store_true", help="check promotion, demotion, password reset and suspension")
    mode.add_argument("--missing", action="store_true", help="recover an MD mirror after a member is unplugged at shutdown")
    mode.add_argument("--replace", action="store_true", help="recover an MD mirror on a new disk through the API")
    mode.add_argument("--xfs", action="store_true", help="single disk and MD, offline restart and import")
    mode.add_argument("--initial-sync", choices=("0", "1", "4", "5", "6", "10"), help="exercise this MD level on new disks")
    mode.add_argument("--containers-mirror", type=Path, help="test personal storage, signed apps and local Docker in a fresh guest")
    mode.add_argument("--sharing-mirror", type=Path, help="real SMB, NFSv4 and FTPS clients against a Debian --sharing-lab mirror")
    mode.add_argument("--package-mirror", type=Path, help="run the APT suite using a signed --zfs-lab mirror")
    mode.add_argument("--zfs-mirror", type=Path, help="run the OpenZFS suite with a signed --zfs-lab mirror")
    parser.add_argument("--zfs-containers", action="store_true", help="also test Docker vfs on the temporary ZFS pool")
    parser.add_argument("--web-maintenance", action="store_true", help="drive signed package or ZFS installation via Web and systemd")
    parser.add_argument("--keyring", type=Path, default=os.environ.get("ZSLMNAS_DEBIAN_KEYRING",
                        "/usr/share/keyrings/debian-archive-keyring.gpg"))
    args = parser.parse_args()
    if args.nested:
        require(os.getenv("ZSLMNAS_UI_LAB") == "1" and DATA_GIB == 20,
                "use browser-test.sh --nested and the standard 20 GiB data disk")
    elif args.reference:
        parser.error("--reference requires --nested")
    if args.zfs_containers and not args.zfs_mirror:
        parser.error("--zfs-containers requires --zfs-mirror and the same signed mirror with --containers-lab")
    if args.web_maintenance and not (args.package_mirror or args.zfs_mirror):
        parser.error("--web-maintenance requires --package-mirror or --zfs-mirror")
    if args.program and os.getenv("ZSLMNAS_UI_LAB") != "1":
        parser.error("--program requires browser-test.sh")
    if args.lifecycle and not args.candidate_deb:
        parser.error("--lifecycle requires --candidate-deb")
    require(os.getuid() != 0 and sys.platform == "linux", "run as an ordinary Linux user")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="zslm-nas-storage-") as tmp:
        wd = Path(tmp)
        count = {"0": 2, "1": 2, "6": 4, "10": 4}.get(args.initial_sync, 3)
        if args.autotask:
            require(DATA_GIB >= 3, "AutoTask pool and checkpoint need a test drive of at least 3 GiB")
        if args.containers_mirror:
            require(DATA_GIB == 5 and os.getenv("ZSLMNAS_VM_BUS", "nvme") == "nvme",
                    "components requires ZSLMNAS_VM_DATA_GIB=5 and NVMe")
            count = 2
        if args.zfs_mirror:
            # Largest topology needs five drives. Reuse the same verified
            # test disks after removal to include signature cleanup checks.
            count = 5
        if args.standby or args.nested:
            count = 1
        if (args.autotask or args.applications or args.privacy or args.ups_mirror or args.link_probe or
                args.interfaces or args.firewall or args.sharing_mirror or args.package_mirror or
                args.accounts or args.lifecycle or args.program or args.availability or args.sftp):
            count = 0
        # No production data lives on the system disk. Supply a separately
        # verified, blank virtio disk for cases that need user-facing files.
        scratch = args.program or args.autotask or args.applications or args.privacy or args.link_probe or args.sharing_mirror or args.lifecycle or args.sftp or args.hardware
        if scratch:
            count += 1
        # acceptance.py checks free disk every half-second in its opt-in
        # sparse mode. Standalone runs reserve the entire data drive sizes.
        want = 14 if os.getenv("ZSLMNAS_LAB_WATCHED") == "1" else 12+DATA_GIB*count
        require(shutil.disk_usage(tmp).free >= want*2**30, f"allow {want} GiB temporary space")
        manifest = wd/"verified.sha256"
        archive = args.zfs_mirror or args.package_mirror or args.sharing_mirror or args.ups_mirror or args.containers_mirror
        if archive:
            subprocess.run([sys.executable, "-I", ROOT/"tools/debian-mirror.py", "--keyring", args.keyring,
                            "--containers-lab" if args.containers_mirror else "--infrastructure-lab" if args.ups_mirror
                            else "--sharing-lab" if args.sharing_mirror else "--zfs-lab",
                            *(["--containers-lab"] if args.zfs_containers else []),
                            "--verify-only", "--checksums", manifest, archive],
                           check=True, timeout=600)
        if args.package_mirror or args.zfs_mirror:
            build = """. ./scripts/offline.sh
check_source
GOOS=linux GOARCH=amd64 GOAMD64=v1 go test -c -trimpath -tags aptlab -ldflags='-s -w -buildid=' -o "$1" ./internal/appliance
"""
            subprocess.run(["bash", "-eu", "-c", build, "aptlab", wd/"aptlab"], cwd=ROOT, check=True, timeout=600)
        if args.nested:
            nested = runpy.run_path(str(LAB/"nested.py"))
            nested["prepare"](args, wd, helpers["checked_copy"], require)
        if args.autotask:
            adapter = runpy.run_path(str(LAB/"autotask_lab.py"))
            helpers["checked_copy"](args.autotask, adapter["ARCHIVE_SHA"], wd/"autotask.tar.gz")
        if args.link_probe:
            helpers["checked_copy"](Path(args.link_probe[0]), args.link_probe[1], wd/"link.iso")
        helpers["prepare_disk"](wd, args)
        if args.program:
            program = runpy.run_path(str(LAB/"program_lab.py"))
            update = program["prepare"](args, wd, helpers["checked_copy"], require)
        if args.candidate_deb:
            path, sha = args.candidate_deb
            helpers["checked_copy"](Path(path), sha, wd/"candidate.deb")
        ports = available_ports()
        sftp = ports.pop()
        port, ssh, http, alt = ports
        vm = wd/"vm"
        env = dict(os.environ, ZSLMNAS_VM_DISPLAY="none", ZSLMNAS_VM_PORT=str(port),
                   ZSLMNAS_VM_SFTP=str(sftp) if args.sftp else "", ZSLMNAS_VM_SSH=str(ssh), ZSLMNAS_VM_HTTP=str(http), ZSLMNAS_VM_ALT=str(alt),
                   ZSLMNAS_VM_SPARE="1" if args.interfaces else "0",
                   ZSLMNAS_VM_DATA_BUS="sata" if args.standby else "virtio",
                   ZSLMNAS_VM_DATA=str(count), ZSLMNAS_VM_BUS=os.getenv("ZSLMNAS_VM_BUS", "nvme"),
                   ZSLMNAS_VM_FIRMWARE=os.getenv("ZSLMNAS_VM_FIRMWARE", "uefi"),
                   ZSLMNAS_VM_REBOOT="1" if args.availability else "0")
        env.pop("ZSLMNAS_VM_MISSING", None)
        child = subprocess.Popen([ROOT/"scripts/qemu.sh", "raw", vm, wd/"disk.img"], env=env,
                                 stdin=subprocess.DEVNULL)
        try:
            pin = helpers["first_boot"](child, vm, port)
            for i in range(1, count+1):
                disk = (vm/f"data{i}.img").lstat()
                require(disk.st_blocks == 0 and disk.st_nlink == 1 and disk.st_size == DATA_GIB*2**30,
                        "expected empty disposable disks")
            def shutdown():
                require(child.poll() is None, "guest exited unexpectedly")
                subprocess.run([sys.executable, "-I", LAB/"monitor.py", vm, "powerdown"], check=True)
                require(child.wait(240) == 0, "guest shutdown failed")

            def power_cycle(missing=0):
                nonlocal child
                shutdown()
                env.pop("ZSLMNAS_VM_MISSING", None)
                if missing:
                    require((args.missing or args.containers_mirror) and missing == 2, "unexpected disk omission")
                    env["ZSLMNAS_VM_MISSING"] = str(missing)
                child = subprocess.Popen([ROOT/"scripts/qemu.sh", "boot", vm], env=env, stdin=subprocess.DEVNULL)
                # Only trust the original guest. Check its TLS leaf before
                # sending credentials and keep the pinned SSH known_hosts.
                require(helpers["first_boot"](child, vm, port) == pin, "identity changed after reboot")
                return child

            original = None

            def suite(cmd, user):
                nonlocal original
                guest = Guest(child, ports, pin, cmd, user, power_cycle, not args.rebuild or original is not None)
                if args.candidate_deb:
                    guest.upgrade(wd/"candidate.deb", sha.lower())
                if scratch:
                    require(not guest.inventory().get("volumes") and not guest.api("homes").get("homes"),
                            "unexpected initial pool")
                    guest.create("scratch", "single", ["vd"+"abcdefghij"[count-1]])
                    require(guest.api("session")["home"] == "/scratch/user/"+guest.user,
                            "missing per-pool administrator directory")
                if args.containers_mirror:
                    runpy.run_path(str(LAB/"components_lab.py"))["test"](guest, wd, archive, manifest, require, wait_for)
                elif args.ups_mirror:
                    runpy.run_path(str(LAB/"ups_lab.py"))["test"](guest, archive, manifest, require, wait_for)
                elif args.sharing_mirror:
                    runpy.run_path(str(LAB/"sharing_lab.py"))["test"](guest, archive, manifest, require, wait_for)
                elif args.package_mirror:
                    guest.packages(archive, manifest, wd/"aptlab", web=args.web_maintenance)
                elif args.zfs_mirror:
                    guest.test_zfs(archive, manifest, wd/"aptlab", web=args.web_maintenance, containers=args.zfs_containers)
                elif args.program:
                    program["test"](guest, update, require, wait_for)
                elif args.lifecycle:
                    guest.lifecycle(sha.lower())
                elif args.availability:
                    runpy.run_path(str(LAB/"availability.py"))["test"](guest, vm, require, wait_for, helpers["first_boot"])
                elif args.nested:
                    nested["test"](guest, wd, args.nested[1].lower(), require, wait_for)
                elif args.link_probe:
                    runpy.run_path(str(LAB/"system_controls.py"))["probe"](guest, wd/"link.iso", require, wait_for)
                elif args.interfaces:
                    runpy.run_path(str(LAB/"system_controls.py"))["interfaces"](guest, require, wait_for)
                elif args.firewall:
                    runpy.run_path(str(LAB/"system_controls.py"))["firewall"](guest, require)
                elif args.hardware:
                    runpy.run_path(str(LAB/"hardware.py"))["test"](guest, require, wait_for)
                elif args.rebuild:
                    if original is None:
                        original = guest.make_original()
                    else:
                        guest.test_rebuild(original)
                elif args.standby:
                    guest.test_standby()
                elif args.sftp:
                    runpy.run_path(str(LAB/"sftp_lab.py"))["test"](guest, wd, sftp, require, wait_for)
                elif args.autotask:
                    try:
                        adapter["test"](guest, wd/"autotask.tar.gz", require, wait_for)
                    except (Exception, SystemExit):
                        adapter["diagnose"](guest)
                        raise
                elif args.privacy:
                    runpy.run_path(str(LAB/"privacy_lab.py"))["test"](guest, require)
                elif args.applications:
                    runpy.run_path(str(LAB/"application_lab.py"))["test"](guest, require, wait_for)
                elif args.accounts:
                    runpy.run_path(str(LAB/"account_lab.py"))["test"](guest, wd, require)
                elif args.replace or args.missing:
                    guest.test_raid(replace=True, missing=args.missing)
                elif args.xfs:
                    guest.test_xfs()
                elif args.initial_sync:
                    guest.test_md(args.initial_sync, count)
                else:
                    guest.run()

            helpers["check_vm"](SimpleNamespace(vm=vm, fingerprint=pin, port=port, ssh_port=ssh), suite)
            if args.ups_mirror:
                require(child.wait(160) == 0, "UPS shutdown failed")
                print("PASS  automatic shutdown of the disposable guest on confirmed battery power")
            else:
                shutdown()
            if args.rebuild:
                # Only the private copy of the checked, pristine image is
                # moved. The three data disks remain in this temporary VM.
                require(original is not None and count == 3 and not (vm/"disk.img").is_symlink() and
                        (vm/"disk.img").lstat().st_nlink == 1, "invalid disposable OS disk")
                (wd/"disk.img").chmod(0o600)
                (wd/"disk.img").replace(vm/"disk.img")
                child = subprocess.Popen([ROOT/"scripts/qemu.sh", "boot", vm], env=env, stdin=subprocess.DEVNULL)
                old_pin, pin = pin, helpers["first_boot"](child, vm, port)
                require(old_pin != pin, "new system retained the old HTTPS identity")
                print("OK replaced only the disposable system disk, new TLS identity", flush=True)
                helpers["check_vm"](SimpleNamespace(vm=vm, fingerprint=pin, port=port, ssh_port=ssh),
                                    suite, existing_md=True)
                shutdown()
            print("PASS  private QEMU disk lab and clean shutdown")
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
