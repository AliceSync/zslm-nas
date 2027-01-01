#!/usr/bin/env python3
"""Make an optional, partial Debian 13 archive without re-signing anything.

Only official InRelease signatures and SHA-256 entries authorize downloads.
Run unprivileged, with a trusted Debian 13 keyring. APT's solver uses empty
status, lists, preferences and caches. No system hooks or installs.
"""
import argparse
import concurrent.futures
import datetime
import email.utils
import hashlib
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[1]
BASE = "https://deb.debian.org/"
SUITES = ("trixie", "trixie-updates", "trixie-security")
COMPONENTS = ("main", "non-free-firmware")
BUILDER_PACKAGES = (
    "debootstrap,debian-archive-keyring,ca-certificates,gdisk,grub-pc-bin,grub-efi-amd64-bin,"
    "grub2-common,squashfs-tools,mtools,xorriso,cpio,xz-utils,zstd,gzip,util-linux,fdisk,"
    "dosfstools,e2fsprogs,mount,initramfs-tools-core,kmod,procps,busybox-static,linux-image-amd64"
)


def require(ok, error):
    if not ok:
        raise SystemExit(error)


def run(*args, env=None):
    return subprocess.check_output(args, text=True, env=env)


def valid(path, length, digest):
    if not path.is_file() or path.stat().st_size != length:
        return False
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest() == digest


def download(url, dest, length, digest=None):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if digest and valid(dest, length, digest):
        return
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
        temp = Path(f.name)
    try:
        subprocess.run(["curl", "-q", "-fsS", "--proto", "=https", "--max-time", "240",
                        "--max-filesize", str(length), "--retry", "3", "-o", str(temp), url],
                       check=True)
        if digest:
            require(valid(temp, length, digest), f"wrong SHA-256 or length: {url}")
        temp.replace(dest)
    finally:
        temp.unlink(missing_ok=True)


def stamp(s):
    return email.utils.parsedate_to_datetime(s).timestamp()


def get_indexes(root, keys, cached=False, sections=COMPONENTS, add_missing=False):
    all_records = {}
    for suite in SUITES:
        prefix = BASE + ("debian-security/" if suite.endswith("-security") else "debian/")
        dist = "dists/" + suite + "/"
        signed = root / dist / "InRelease"
        if not cached:
            download(prefix + dist + "InRelease", signed, 3_000_000)
        # Parse only the cleartext emitted by the signature verifier.
        if shutil.which("gpgv"):
            text = "\n" + run("gpgv", "--keyring", str(keys), "--output", "-", str(signed))
        else:
            # sqv prints signers on stdout. The authenticated content goes to a file.
            with tempfile.TemporaryDirectory() as tmp:
                verified = Path(tmp) / "release"
                run("sqv", "--cleartext", "--keyring", str(keys), "--output", str(verified), str(signed))
                text = "\n" + verified.read_text(encoding="utf-8")
        require("\nOrigin: Debian\n" in text and f"\nCodename: {suite}\n" in text, "wrong suite")
        date = stamp(re.search(r"(?m)^Date: (.+)", text)[1])
        until = re.search(r"(?m)^Valid-Until: (.+)", text)
        require(date <= time.time() + 300 and (stamp(until[1]) if until else date + 180*86400) > time.time(),
                "check local clock and mirror expiry")
        require(suite == "trixie" or until, "missing expiry")
        print(suite, datetime.datetime.fromtimestamp(date, datetime.timezone.utc),
              hashlib.sha256(signed.read_bytes()).hexdigest(), flush=True)
        for section in sections:
            idx = section + "/binary-amd64/Packages.xz"
            match = re.search(r"(?m)^ ([a-f0-9]{64}) +(\d+) " + re.escape(idx) + "$", text)
            require(match, f"missing signed {idx}")
            part = root / dist / idx
            if not cached:
                download(prefix + dist + idx, part, int(match[2]), match[1])
            elif add_missing and section == "contrib" and not part.exists():
                # Pinned by this cached InRelease. Never mix archive dates.
                url = prefix + dist + section + "/binary-amd64/by-hash/SHA256/" + match[1]
                download(url, part, int(match[2]), match[1])
            require(valid(part, int(match[2]), match[1]), "index mismatch")
            raw = lzma.decompress(part.read_bytes())
            # Keep only the subset of fields needed for signed .deb lookups.
            for stanza in raw.split(b"\n\n"):
                d = dict(re.findall(rb"(?m)^(Package|Version|Architecture|Filename|Size|SHA256): (.+)$", stanza))
                if d.get(b"Architecture") not in (b"amd64", b"all"):
                    continue
                name, version, filename, size, sha = (d[k].decode() for k in
                    (b"Package", b"Version", b"Filename", b"Size", b"SHA256"))
                require(re.fullmatch(r"pool/[a-zA-Z0-9_+./~-]+\.deb", filename) and
                        ".." not in filename.split("/") and re.fullmatch("[a-f0-9]{64}", sha), "bad path")
                all_records[(name, version, suite)] = (prefix, filename, int(size), sha)
    return all_records


def solve(root, keys, seed, suites, sections=COMPONENTS):
    # The local mirror need not contain any .deb yet. Simulate with the signed
    # indexes before fetching the resulting versioned dependency closure.
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        for name in ("lists/partial", "cache/archives/partial", "empty", "log"):
            (base/name).mkdir(parents=True)
        (base/"status").touch()
        (base/"apt.conf").write_text(f'Dir::Etc::Parts "{base}/empty";\n'
                                     'Dir::Etc::main "/dev/null";\n')
        (base/"sources.list").write_text("".join(
            f"deb [signed-by={keys} by-hash=no] file:{root} {suite} {' '.join(sections)}\n"
            for suite in suites))
        env = dict(os.environ, APT_CONFIG=str(base/"apt.conf"), LC_ALL="C")
        flags = ["apt-get", "-o", f"Dir::State={base}", "-o", f"Dir::State::status={base}/status",
                 "-o", f"Dir::Etc={base}", "-o", f"Dir::Cache={base}/cache",
                 "-o", f"Dir::Log={base}/log", "-o", "Dir::Etc::sourceparts=empty",
                 "-o", "Dir::Etc::preferencesparts=empty", "-o", "Acquire::Languages=none",
                 "-o", "Acquire::Check-Valid-Until=true", "-o", "Acquire::AllowInsecureRepositories=false",
                 "-o", "APT::Architecture=amd64", "-o", "Debug::NoLocking=true"]
        run(*flags, "--error-on=any", "update", env=env)
        result = run(*flags, "--simulate", "--no-install-recommends", "--no-remove", "install", *seed, env=env)
        packages = re.findall(r"(?m)^Inst ([^ :]+)(?::amd64)? \(([^ ]+)", result)
        require(len(packages)>50, "incomplete solver result")
        return packages


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--keyring", type=Path, default="/usr/share/keyrings/debian-archive-keyring.gpg")
    p.add_argument("--no-firmware", action="store_true")
    p.add_argument("--builder", action="store_true", help="also cache Debian image building tools")
    p.add_argument("--seed", type=Path, help="extract a verified Debian root for the QEMU builder")
    p.add_argument("--zfs-lab", action="store_true", help="include Debian contrib and OpenZFS/DKMS for an isolated storage lab only")
    p.add_argument("--infrastructure-lab", action="store_true", help="test UPS monitoring, virtual networking and firewall rules with signed Debian tools")
    p.add_argument("--containers-lab", action="store_true", help="include Debian Docker, CLI and skopeo for offline container tests")
    p.add_argument("--sharing-lab", action="store_true", help="include the signed Debian SMB, NFS and FTPS daemons and test clients")
    p.add_argument("--installer-tools", type=Path, metavar="NEW_DIR", help="extract signed Python, Pillow and Noto CJK files for an unprivileged Debian 13 build")
    p.add_argument("--browser-lab", action="store_true", help="cache Chromium, driver, fonts, OVMF and ISO tools for UI tests only")
    p.add_argument("--browser-tools", type=Path, metavar="NEW_DIR", help="extract only the verified browser lab dependencies into a private Debian 13 directory")
    p.add_argument("--disk-lab", action="store_true", help="seed a minimal private QEMU test for MD and ext4 operations")
    p.add_argument("--wifi-lab", action="store_true", help="include hostapd for isolated virtual wireless tests")
    p.add_argument("--verify-only", action="store_true", help="never use the network")
    p.add_argument("--use-indexes", action="store_true", help="reuse signed unexpired local indexes")
    p.add_argument("--plan", action="store_true", help="fetch indexes only")
    p.add_argument("--checksums", type=Path, metavar="NEW_FILE",
                   help="write relative SHA256SUMS for verified indexes and selected packages")
    args = p.parse_args()
    if args.checksums and (args.plan or os.path.lexists(args.checksums)):
        p.error("--checksums requires a new output file and a completed verification (no --plan)")
    require(os.geteuid()!=0, "run as an ordinary user")
    os.environ["LC_ALL"] = "C"
    root, keys = args.directory.resolve(), args.keyring.absolute()
    require(all(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(x)) for x in (root, keys)), "use a simple local path")
    root.mkdir(parents=True, exist_ok=True)
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o022,
            "mirror must be a private directory (chmod 700)")
    require(not any(f.is_symlink() for f in root.rglob("*")), "links in mirror")
    sections = COMPONENTS + (("contrib",) if args.zfs_lab else ())
    records = get_indexes(root, keys, args.verify_only or args.use_indexes, sections,
                          add_missing=args.zfs_lab and args.use_indexes and not args.verify_only)
    script = (REPO / "scripts/make-image.sh").read_text()
    packages = re.search(r"(?m)^packages=(.+)$", script)[1]
    def base_names(selection):
        with tempfile.TemporaryDirectory() as temp:
            lines = run("debootstrap", "--arch=amd64", "--variant=minbase", "--merged-usr",
                        "--force-check-gpg", "--keyring=" + str(keys), "--include=" + selection,
                        "--print-debs", "trixie", temp + "/root", "file://" + str(root))
        # Debian 13's sqv also prints one signer fingerprint per line.
        packages = set()
        for line in lines.splitlines():
            if re.fullmatch(r"[A-F0-9]{40}", line):
                continue
            for name in line.split():
                require(re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name), "invalid debootstrap package")
                packages.add(name)
        return packages

    base = base_names(packages)
    packages = BUILDER_PACKAGES
    if args.disk_lab:
        packages = "mdadm,util-linux,mount,e2fsprogs,kmod,udev,busybox-static,linux-image-amd64"
    if args.wifi_lab:
        packages += ",hostapd,wpasupplicant,iw,wireless-regdb,rfkill,iproute2"
    builder = base_names(packages) if args.builder or args.seed else set()
    base.update(builder)
    wanted = sorted(base)
    require({"apt", "wpasupplicant", "linux-image-amd64"} <= set(wanted), "debootstrap failed")
    files = {}
    def add(rec):
        prefix, path, length, digest = rec
        require(path not in files or files[path][3] == digest, "archive conflict")
        files[path] = rec
    for name in wanted:
        found = [value for (n, _, suite), value in records.items() if n==name and suite=="trixie"]
        require(len(found)==1, "missing base package " + name)
        add(found[0])
    if not args.no_firmware:
        wanted += re.search(r"(?m)common\).*?install (firmware-.+?) ;;", script)[1].split()
    if args.wifi_lab and not builder:
        wanted.append("hostapd")
    if args.infrastructure_lab:
        wanted += ["nut-client", "nut-server", "nftables", "ovmf", "dnsmasq-base", "iproute2", "netcat-openbsd", "python3", "openssl"]
    if args.containers_lab:
        wanted += ["docker.io", "docker-cli", "skopeo"]
    if args.sharing_lab:
        wanted += ["samba", "samba-common-bin", "smbclient", "nfs-kernel-server", "nfs-common", "vsftpd", "openssl", "python3"]
    if args.zfs_lab:
        wanted += ["zfs-dkms", "zfsutils-linux", "linux-headers-amd64"]
    def resolve(selection):
        resolved = []
        for name, version in solve(root, keys, selection, SUITES, sections):
            found = next((records[(name,version,s)] for s in SUITES if (name,version,s) in records), None)
            require(found, f"unverified package {name}={version}")
            add(found)
            resolved.append(found)
        return resolved
    resolve(wanted)
    seed = resolve(sorted(builder)) if builder else []
    installer = resolve(["python3-pil", "fonts-noto-cjk"]) if args.installer_tools else []
    browser = resolve(["chromium", "chromium-driver", "fonts-noto-cjk", "xorriso", "ovmf"]) if args.browser_lab or args.browser_tools else []
    print(len(files), "packages,", sum(x[2] for x in files.values())//1048576, "MiB", flush=True)
    if args.plan:
        return
    def acquire(record):
        prefix, path, length, digest = record
        if not args.verify_only:
            download(prefix + path, root / path, length, digest)
        require(valid(root / path, length, digest), "missing or invalid: " + path)
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        for i, _ in enumerate(pool.map(acquire, files.values()), 1):
            if i % 30 == 0:
                print("verified", i, flush=True)
    for directory, selected in ((args.seed, seed), (args.installer_tools, installer), (args.browser_tools, browser)):
        if not directory:
            continue
        dest = directory.absolute()
        dest.mkdir(mode=0o700)
        # Extract, never install: no postinst or untrusted hook runs on the
        # developer's machine. Only files from this verified plan are used.
        for _, path, length, digest in sorted(selected, key=lambda x: "/base-files_" not in x[1]):
            require(valid(root / path, length, digest), "changed package " + path)
            subprocess.run(["dpkg-deb", "--extract", root / path, dest], check=True)
        # dpkg-deb can restore the archive root's 0755 permissions.
        dest.chmod(0o700)
        print("Extracted", len(selected), "packages into", dest, flush=True)
    if args.checksums:
        # Include only this build's closure, even in a shared cache with older
        # package versions or extra firmware for a separate lab.
        hashes = {path: digest for _, path, _, digest in files.values()}
        for suite in SUITES:
            for suffix in ("InRelease", *(c + "/binary-amd64/Packages.xz" for c in sections)):
                path = f"dists/{suite}/{suffix}"
                with (root / path).open("rb") as stream:
                    hashes[path] = hashlib.file_digest(stream, "sha256").hexdigest()
        with args.checksums.open("x", encoding="ascii") as stream:
            for path, digest in sorted(hashes.items()):
                stream.write(f"{digest}  {path}\n")
    print("Ready", "file://" + str(root))


if __name__ == "__main__":
    main()
