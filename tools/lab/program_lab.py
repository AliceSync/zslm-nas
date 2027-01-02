"""Sign a digest-pinned locally built installer with a one-use lab key only."""
from pathlib import Path
import re
import shlex
import subprocess


def prepare(args, wd, checked_copy, require):
    path, digest = args.program
    candidate = Path(path)
    require(re.fullmatch(r'zslm-nas-\d+\.\d+\.\d+-install-amd64\.tar\.gz', candidate.name),
            "expected locally built installer name")
    checked_copy(candidate, digest, wd/candidate.name)
    (wd/"SHA256SUMS").write_text(f"{digest.lower()}  {candidate.name}\n", encoding="ascii")
    keygen = "/usr/bin/ssh-keygen"
    subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", "lab-release"], cwd=wd, check=True)
    subprocess.run([keygen, "-q", "-Y", "sign", "-f", "lab-release", "-n",
                    "zslm-nas.release.v1", "SHA256SUMS"], cwd=wd, check=True)
    (wd/"lab-release").unlink()
    pin = subprocess.check_output([keygen, "-lf", "lab-release.pub"], cwd=wd, text=True).split()[1]
    require(re.fullmatch(r"SHA256:[A-Za-z0-9+/]+", pin), "unexpected lab signing identity")
    return wd/candidate.name, digest.lower(), pin


def test(guest, data, require, wait_for):
    archive, digest, pin = data
    guest.live()
    previous = guest.api("session")["build"]["id"]
    path, content = guest.sample("scratch")
    require(not guest.api("program").get("signer"), "test image already trusts a release signer")
    public = (archive.parent/"lab-release.pub").read_text(encoding="ascii")
    guest.sudo('test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; '
               'printf %s '+shlex.quote(public)+' | /usr/bin/zslm-nas trust-release '+shlex.quote(pin))
    require(guest.api("program")["signer"] == pin, "public key was not pinned in disposable guest")
    guest.browser_view("program", archive=str(archive), digest=digest, signer=pin)
    def status():
        result = guest.sudo("cat /var/lib/zslm-nas-agent/program-update.json")
        from json import loads
        job = loads(result)
        if job["status"] in ("prepared", "queued", "installing"):
            return False
        require(job["status"] == "success", "program installation: "+job.get("message", job["status"]))
        return job["id"]
    job_id = wait_for(status, "independent dpkg program worker", 300)
    guest.wait_web()
    report = guest.api("program")["report"]
    current = guest.api("session")["build"]["id"]
    require(report["id"] == job_id and report["sha256"] == digest and report["status"] == "success" and
            current != previous and report["build"] == current, "wrong running build")
    guest.api("program", dict(action="install", id=job_id), expected=400)
    require(guest.api("content?path="+path, raw=True) == content, "file lost on program update")
    guest.sudo('test -z "$(dpkg --audit)" && test ! -e /var/lib/zslm-nas-agent/program-'+job_id)
    guest.cold_boot()
    require(guest.api("session")["build"]["id"] == current and guest.api("program")["signer"] == pin
            and guest.api("content?path="+path, raw=True) == content, "identity or data lost after restart")
    guest.sudo("/usr/bin/zslm-nas revoke-release")
    require(not guest.api("program").get("signer"), "unexpected release signer after revocation")
    print("PASS  signing key revoked through the local administrator console")
    print("PASS  signed update", previous, "to", current, "replay refused, cleanup, reboot, same account, TLS and files")
