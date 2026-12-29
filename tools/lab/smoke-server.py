#!/usr/bin/env python3
"""Run a trusted local relay release without root, installation or external traffic."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import runpy
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
lab = runpy.run_path(str(ROOT/"tools/lab/smoke-cloud.py"))
require = lab["require"]
EXE = "zslm-nas-server"
FILES = ("GO-LICENSE", "LICENSE", "README.md", "VERSION", "install.sh", "uninstall.sh", EXE, EXE+".service")
LOCAL = "127.0.0.1"


def unpack(kit, digest, path, version):
    names = {f"{EXE}-{version}-linux-{arch}.tar.gz": arch for arch in ("amd64", "arm64")}
    require(kit.name in names, "expected a relay release matching this checkout")
    arch = names[kit.name]
    folder = kit.name.removesuffix(".tar.gz")
    lab["checked_copy"](kit, digest, path/"kit.tar.gz")
    # Read a fixed set, never extract tar paths, links, modes or ownership.
    data = {}
    with tarfile.open(path/"kit.tar.gz", mode="r|gz") as src:
        root = src.next()
        require(root and root.isdir() and root.name == folder, "unexpected package directory")
        while item := src.next():
            name = item.name.removeprefix(folder+"/")
            require(item.name == folder+"/"+name and name in (*FILES, "SHA256SUMS")
                    and item.isreg() and not item.issparse() and name not in data
                    and 0 < item.size <= (32 << 20 if name == EXE else 1 << 20), "unexpected archive member")
            data[name] = src.extractfile(item).read()
    require(set(data) == {*FILES, "SHA256SUMS"}, "incomplete kit")
    manifest = "".join(f"{hashlib.sha256(data[k]).hexdigest()}  {k}\n" for k in FILES)
    require(data["SHA256SUMS"] == manifest.encode(), "internal checksum mismatch")
    require(data["VERSION"] == f"{version} {arch}\n".encode(), "wrong package version")
    elf = data[EXE]
    require(elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") ==
            {"amd64": 62, "arm64": 183}[arch], "wrong executable architecture")
    with (path/EXE).open("xb") as out:
        out.write(elf)
    (path/EXE).chmod(0o700)
    return arch


def probe(tool, wd, version):
    state = wd/"state"
    runtime = dict(PATH="/usr/bin:/bin", HOME=str(wd), TMPDIR=str(wd), LC_ALL="C")
    def run(op, *args, fail=False):
        cmd = [*tool, op] if op == "version" else [*tool, op, "-state", state, *args]
        result = subprocess.run(cmd, cwd=wd, env=runtime, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        require(result.returncode == (1 if fail else 0), "unexpected status for "+op)
        return result.stdout

    require(run("version") == f"{EXE} {version}\n".encode(), "wrong binary version")
    public, admin = lab["ports"]()
    site = f"{LOCAL}:{public}"
    panel = f"localhost:{admin}"
    init = ("init", "-name", site, "-listen", site, "-zone", "nas.example.test",
            "-admin", f"{LOCAL}:{admin}", "-admin-name", panel)
    run(*init)
    info = run("info")
    run(*init, fail=True)
    require(info == run("info") and site.encode() in info and panel.encode() in info, "configuration changed")
    require(all(f.stat().st_mode & 0o077 == 0 for f in (state, *state.iterdir())), "unsafe state permissions")
    routes = {"site": (site, public, LOCAL), "panel": (panel, admin, "localhost")}
    contexts, pins = {}, {}
    for target in routes:
        pem = run("export-cert", "-target", target)
        require(pem.startswith(b"-----BEGIN CERTIFICATE-----") and b"PRIVATE" not in pem, "unsafe export")
        der = ssl.PEM_cert_to_DER_cert(pem.decode())
        pins[target] = hashlib.sha256(der).hexdigest().upper().encode()
        require(pins[target] in info, "certificate fingerprint mismatch")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cadata=pem.decode())
        contexts[target] = ctx
    require(pins["site"] != pins["panel"], "public and admin certificates must differ")

    def get(target, path, expected, host=None):
        authority, port, domain = routes[target]
        with socket.create_connection((LOCAL, port), timeout=10) as raw, \
                contexts[target].wrap_socket(raw, server_hostname=domain) as tls:
            require(tls.version() == "TLSv1.3" and
                    hashlib.sha256(tls.getpeercert(True)).hexdigest().upper().encode() == pins[target],
                    "unexpected transport")
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host or authority}\r\nConnection: close\r\n\r\n".encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                body = response.read(1 << 20)
                require(response.status == expected, f"{target} {path}: {response.status}, expected {expected}")
                if path == "/" and not host:
                    require(response.getheader("Content-Security-Policy") and "作死Nas".encode() in body,
                            "missing page or CSP")
                return body

    srv = subprocess.Popen([*tool, "serve", "-state", state], cwd=wd, env=runtime, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.monotonic()+30
        while True:
            require(srv.poll() is None, "server exited before HTTPS check")
            try:
                require(b"/portal.js" in get("site", "/", 200), "wrong public page")
                break
            except ConnectionRefusedError:
                if time.monotonic() >= end:
                    raise
                time.sleep(.1)
        require(b"/admin.js" in get("panel", "/", 200), "wrong management page")
        get("site", "/admin.js", 404)
        get("site", "/api", 404)
        get("panel", "/portal.js", 404)
        get("panel", "/", 403, site)
        get("site", "/", 403, panel)
        require(json.loads(get("panel", "/api", 200)).get("setup") is True, "private setup not available")
    finally:
        if srv.poll() is None:
            srv.terminate()
        try:
            code = srv.wait(timeout=15)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait()
            raise
    require(code == 0, "unclean shutdown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("--emulator", type=Path, help="absolute path to trusted local qemu-aarch64 on amd64")
    args = parser.parse_args()
    require(os.getuid() != 0 and sys.platform == "linux", "run as an ordinary Linux user")
    os.umask(0o077)
    version = subprocess.check_output([ROOT/"cloud/scripts/version.sh"], text=True).strip()
    native = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    with tempfile.TemporaryDirectory(prefix="zslm-relay-") as tmp:
        wd = Path(tmp)
        arch = unpack(args.kit, args.sha256, wd, version)
        tool = [wd/EXE]
        if em := args.emulator:
            require(native == "amd64" and arch == "arm64" and em.is_absolute() and em.is_file()
                    and os.access(em, os.X_OK) and em.name in ("qemu-aarch64", "qemu-aarch64-static"),
                    "use a trusted absolute qemu-aarch64 executable for ARM64 on AMD64")
            tool.insert(0, em)
        else:
            require(native == arch, "select a native build or supply --emulator")
        probe(tool, wd, version)
        print("PASS", version, arch, "emulated" if args.emulator else "native",
              "kit, init, overwrite refusal, state permissions, pinned TLS 1.3, panel isolation and shutdown")


if __name__ == "__main__":
    main()
