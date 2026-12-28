#!/usr/bin/env python3
"""Optional, unprivileged QEMU/OVMF tools for an Ubuntu amd64 workstation.

Uses the machine's already acquired archive.ubuntu.com APT lists. Only the
archive's signed amd64 indexes, package sizes and SHA-256 values are trusted.
This helper never invokes apt install, package hooks, sudo or a login shell.
Normally install QEMU with the host package manager instead.
"""
import argparse
import concurrent.futures
import datetime
import email.utils
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

ARCHIVE = "https://archive.ubuntu.com/ubuntu/"
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
LISTS = Path("/var/lib/apt/lists")


def command(*args):
    return subprocess.check_output(args, env=dict(os.environ, LC_ALL="C"))


def require(ok, why):
    if not ok:
        raise SystemExit(why)


def records(suite, component):
    base = LISTS / ("archive.ubuntu.com_ubuntu_dists_" + suite + "_")
    release = Path(str(base) + "InRelease")
    content = "\n" + command("gpgv", "--keyring", KEYRING, "--output", "-", str(release)).decode()
    require(f"\nSuite: {suite}\n" in content and "\nOrigin: Ubuntu\n" in content,
            "wrong archive or suite")
    now = datetime.datetime.now(datetime.timezone.utc)
    date = email.utils.parsedate_to_datetime(re.search(r"(?m)^Date: (.+)", content)[1])
    until = re.search(r"(?m)^Valid-Until: (.+)", content)
    require(date <= now + datetime.timedelta(minutes=5), "future index")
    require(not until or now < email.utils.parsedate_to_datetime(until[1]), "expired index")
    if suite.endswith("-updates"):
        require(now - date < datetime.timedelta(days=7), "refresh the local APT cache first")
    data = Path(str(base) + component + "_binary-amd64_Packages")
    if not data.exists():
        data = Path(str(data) + ".lz4")
    raw = command("/usr/lib/apt/apt-helper", "cat-file", str(data))
    entry = re.search(r"(?m)^ ([\da-f]{64})\s+(\d+) " + component +
                      "/binary-amd64/Packages$", content)
    require(entry and len(raw) == int(entry[2]) and hashlib.sha256(raw).hexdigest() == entry[1],
            f"index integrity failure for {suite}/{component}")
    for part in raw.split(b"\n\n"):
        if part.startswith(b"Package: "):
            yield part.split(b"\n", 1)[0][9:].decode(), part


def select(wanted):
    codename = re.search(r"(?m)^VERSION_CODENAME=([a-z]+)$", Path("/etc/os-release").read_text())
    require(codename and command("dpkg", "--print-architecture").strip() == b"amd64",
            "Ubuntu amd64 required")
    found = {}
    for suite in [codename[1] + "-updates", codename[1]]:
        for component in ["main", "universe"]:
            for name, body in records(suite, component):
                if name in wanted and name not in found:
                    info = dict(re.findall(r"(?m)^([A-Za-z0-9-]+): (.+)$", body.decode()))
                    require(info["Architecture"] in ("amd64", "all"), "wrong architecture")
                    require(re.fullmatch(r"pool/[\w+./~-]+\.deb", info["Filename"]) and
                            ".." not in info["Filename"].split("/"), "bad path")
                    require(re.fullmatch(r"[0-9a-f]{64}", info["SHA256"]), "missing digest")
                    found[name] = info
    require(set(found) == wanted, "unavailable packages: " + ", ".join(wanted - set(found)))
    return found


def fetch(index):
    target = Path("packages") / (index["Package"] + ".deb")
    def valid(p):
        return p.stat().st_size == int(index["Size"]) and hashlib.sha256(p.read_bytes()).hexdigest() == index["SHA256"]
    require(not target.is_symlink(), "link in package cache")
    if target.exists():
        require(valid(target), f"remove stale cached file {target}")
        return target
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        subprocess.run(["curl", "-q", "--fail", "--silent", "--show-error", "--proto", "=https",
                        "--max-filesize", index["Size"], "--max-time", "150",
                        "--retry", "2", "--output", str(tmp), ARCHIVE + index["Filename"]], check=True)
        require(valid(tmp), "package integrity failure")
        os.link(tmp, target)
        print(index["Package"], index["Version"], "verified", flush=True)
    finally:
        tmp.unlink(missing_ok=True)
    return target


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directory", type=Path, help="private scratch directory")
    ap.add_argument("packages", nargs="+")
    args = ap.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "use as a non-root user")
    args.directory.mkdir(exist_ok=True)
    os.chdir(args.directory)
    here = Path(".").stat()
    require(here.st_uid == os.getuid() and not here.st_mode & 0o022, "use a private directory")
    for name in ("packages", "tools"):
        path = Path(name)
        require(not path.is_symlink(), "unsafe cache path")
        path.mkdir(exist_ok=True)
        st = path.stat()
        require(st.st_uid == os.getuid() and not st.st_mode & 0o022, "unsafe cache permissions")
    chosen = select(set(args.packages))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        files = list(pool.map(fetch, chosen.values()))
    for filename in files:
        subprocess.run(["dpkg-deb", "--extract", str(filename), "tools"], check=True)
    print("Verified and unpacked", len(files), "packages in", Path("tools").resolve())


if __name__ == "__main__":
    main()
