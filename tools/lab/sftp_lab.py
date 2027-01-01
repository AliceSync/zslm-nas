"""OpenSSH interoperability, confined files and revocation on a private QEMU guest."""
import copy
from pathlib import Path
import secrets
import select
import subprocess


def test(owner, tmp, port, require, wait_for):
    owner.live()
    status = owner.api("sftp")
    require(status["available"] and not status["enabled"] and not status["running"], "SFTP not off by default")
    require(status["fingerprint"] == owner.api("system")["hostFingerprint"], "host fingerprint mismatch")
    staff = copy.copy(owner)
    staff.user = "fileguest"
    staff.password = secrets.token_urlsafe(14)
    staff.cookie = staff.csrf = ""
    folder = "/scratch/exchange"

    def policy(action, **kwargs):
        revision = owner.api("policy")["revision"]
        owner.api("policy", dict(revision=revision, action=action, **kwargs))

    owner.api("files", dict(action="mkdir", path=folder))
    payload = secrets.token_bytes(320000)
    owner.api("files?path="+folder+"/hello.bin", payload, (200, 201, 204))
    owner.api("files?path="+folder+"/restricted.bin", b"hidden", (200, 201, 204))
    policy("addUser", role="member", name=staff.user, newPassword=staff.password)
    policy("rule", rule=dict(path="/scratch", subject="user:"+staff.user, allow=1, selfOnly=True))
    policy("rule", rule=dict(path=folder, subject="user:"+staff.user, allow=7))
    policy("rule", rule=dict(path=folder+"/restricted.bin", subject="user:"+staff.user, deny=31))
    member = staff.api("login", dict(user=staff.user, password=staff.password))
    staff.csrf = member["csrf"]
    require(member["role"] == "member" and not member.get("ssh"), "member received shell access")
    staff.api("sftp", dict(action="enable"), 403)

    key = tmp/"sftp-id"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    key_text = key.with_suffix(".pub").read_text().strip()
    grant = dict(action="add", root=folder, mode="read", days=7, label="lab", publicKey=key_text)
    staff.api("sftp", {**grant, "root": "/scratch", "mode": "add"}, 403)
    device = staff.api("sftp", grant)["devices"][0]
    require("publicKey" not in device and device["fingerprint"].startswith("SHA256:"), "unexpected device record")
    owner.api("sftp", grant, 400)
    known = tmp/"sftp-known"
    trusted = next(x.split("=", 1)[1] for x in owner.ssh if str(x).startswith("UserKnownHostsFile="))
    lines = Path(trusted).read_text().strip().splitlines()
    require(len(lines) == 1 and lines[0].split()[1] == "ssh-ed25519", "missing pinned guest key")
    known.write_text(f"[127.0.0.1]:{port} "+" ".join(lines[0].split()[1:])+"\n")
    options = ["-F", "/dev/null", "-i", str(key), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "IdentityAgent=none",
               "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile="+str(known)]
    remote = "zslm-nas-sftp@127.0.0.1"

    def run(commands, success=True):
        owner.live()
        ret = subprocess.run(["sftp", "-b", "-", "-P", str(port), *options, remote], input=commands+"\n",
                             text=True, cwd=tmp, capture_output=True, timeout=50)
        require((ret.returncode == 0) == success, "unexpected SFTP result "+ret.stderr[:240])
        return ret.stdout

    def diagnostic():
        # No per-login environment, key material, or secrets are printed.
        logs = owner.sudo("systemctl show zslm-nas-sftp -p ActiveState -p Result; "
                          "journalctl --no-pager -n 15 -u zslm-nas-sftp.service | "
                          "grep -Ev 'TICKET|environment|ssh-ed25519 |AuthorizedKeysCommand|SHA256:' || :")
        print(logs[-1200:])

    try:
        enabled = owner.api("sftp", dict(action="enable"))
        require(enabled["running"], "service did not start")
        print("OK independent SFTP opt-in, private client and pinned SSH host key")
        listing = run("ls -1\nget hello.bin received")
        require("restricted.bin" not in listing and "hello.bin" in listing and
                (tmp/"received").read_bytes() == payload, "SFTP directory or read ACL")
        run("get restricted.bin denied", False)
        run("put received readonly.bin", False)
        shell = subprocess.run(["ssh", "-p", str(port), *options, remote, "printf SHELL"],
                               input="", text=True, capture_output=True, timeout=20)
        require(shell.returncode and "SHELL" not in shell.stdout, "file key allowed shell commands")
        # Keep a real subsystem session idle while withdrawing its grant.
        # Its stdin stays open so only server-side revocation can end it.
        with subprocess.Popen(["ssh", "-T", "-p", str(port), *options, "-s", remote, "sftp"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as idle:
            try:
                idle.stdin.write(bytes.fromhex("000000050100000003"))
                idle.stdin.flush()
                ready, _, _ = select.select([idle.stdout], [], [], 12)
                require(ready and idle.stdout.read(9) == bytes.fromhex("000000050200000003"), "idle session handshake")
                staff.api("sftp", dict(action="revoke", id=device["id"]))
                idle.wait(timeout=12)
            finally:
                if idle.poll() is None:
                    idle.terminate()
        run("ls", False)
        print("OK read-only grant, denied file, shell denial, idle disconnect and key revocation")
        device = staff.api("sftp", {**grant, "mode": "add"})["devices"][0]
        run("mkdir copies\nput received copies/published.bin\nget copies/published.bin second")
        require((tmp/"second").read_bytes() == payload, "SFTP write readback")
        run("put received copies/published.bin", False)
        run("rm copies/published.bin", False)
        require(owner.api("content?path="+folder+"/copies/published.bin", raw=True) == payload,
                "failed overwrite or remove changed published file")
        policy("rule", rule=dict(path=folder, subject="user:"+staff.user, allow=3, deny=4))
        run("put received gone.bin", False)
        policy("revokeDevices", name=staff.user)
        run("ls", False)
        print("OK atomic upload, no overwrite/delete, updated directory ACL and administrator revocation")
        owner.sudo("systemctl stop zslm-nas-sftp.service")
        require(owner.api("session")["role"] == "admin" and not owner.api("sftp")["running"],
                "SFTP outage affected web or unknown service state")
        owner.api("sftp", dict(action="disable"))
        require(owner.sudo("systemctl is-active ssh.service").strip() == "active", "admin SSH affected")
        owner.sudo("test \"$(systemctl is-enabled zslm-nas-sftp.service || :)\" = disabled")
        print("PASS  isolated SFTP outage, shutdown and independent Web and SSH availability")
    except (SystemExit, subprocess.SubprocessError):
        diagnostic()
        raise
