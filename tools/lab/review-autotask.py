#!/usr/bin/env python3
"""Reproduce the exact reviewed AutoTask standard binary and UI, offline.

Run as an ordinary Linux amd64 user in a clean build environment with Go
1.27.5. Inputs are verified in memory before any parsing or compilation.
No downloaded binary, shell script, release workflow or go:generate is run.
"""
import argparse
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
BASE = "AutoTask-2.2.0-rc.1"
SOURCE = "30f8390700111463f2227b1ee09abb7ccb024133359a5b3d5be5c572705db26c"
ARCHIVE = "c16314009165bb4ca21236f0860c454c31e2ace9ac4b0253c65f5e169cd35ef9"
PROGRAM = "d8be01d2291d5df2df529a3cd4a0a8c721b57120d501f7b139cf4e5e4e6e2a42"
BUNDLE = "2f92a8789f26878d7494d0d826779edca1df93e65105fc10b1f546d746710403"
PROBE = r'''package main

import (
    "autotask/internal/web"
    "encoding/json"
    "net/http/httptest"
    "os"
)

func main() {
    s := web.New(nil, "127.0.0.1:45678", "unused", "2.2.0-rc.1")
    files := map[string]string{}
    for _, name := range []string{
        "index.html", "style.css", "favicon.svg", "app.js", "dialogs.js",
        "permissions.js", "editor.js", "ui.js", "subscriptions.js", "signing.js",
        "network.js", "credentials.js", "notifications.js", "run.js",
        "templates.js", "signing-presets.js",
    } {
        r := httptest.NewRequest("GET", "http://127.0.0.1:45678/"+name, nil)
        r.RemoteAddr = "127.0.0.1:54321"
        w := httptest.NewRecorder()
        s.ServeHTTP(w, r)
        if w.Code != 200 { panic(name) }
        files[name] = w.Body.String()
    }
    b, err := json.Marshal(files)
    if err != nil { panic(err) }
    if _, err = os.Stdout.Write(b); err != nil { panic(err) }
}
'''


def check(data, digest, label):
    actual = hashlib.sha256(data).hexdigest()
    if actual != digest:
        raise SystemExit(f"Unexpected {label} SHA-256 {actual}")
    print(f"OK  {actual}  {label}", flush=True)
    return data


def read(path, size, expected):
    if not path.is_file():
        raise SystemExit(f"Missing regular file {path.name}")
    with path.open("rb") as f:
        return check(f.read(size+1), expected, path.name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("assets", type=Path, help="directory containing the named source.zip and linux-amd64.tar.gz")
    args = p.parse_args()
    if os.getuid() == 0:
        p.error("use an ordinary unprivileged user")
    os.umask(0o077)
    src = read(args.assets/(BASE+"-source.zip"), 432428, SOURCE)
    package = read(args.assets/(BASE+"-linux-amd64.tar.gz"), 8799582, ARCHIVE)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "GOCACHE", "GOMAXPROCS", "GOMEMLIMIT")
           if k in os.environ}
    env.update(GOENV="off", GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off",
               GOVCS="*:off", GOFLAGS="-mod=readonly -buildvcs=false", GOTELEMETRY="off",
               CGO_ENABLED="0", GOAMD64="v1", LC_ALL="C", TZ="UTC")
    if subprocess.check_output(["go", "version"], cwd=ROOT, env=env).strip() != b"go version go1.27.5 linux/amd64":
        p.error("exact reproduction requires Go 1.27.5 linux/amd64")
    with tempfile.TemporaryDirectory(prefix="at-") as tmp:
        wd = Path(tmp).resolve()
        with zipfile.ZipFile(io.BytesIO(src)) as z:
            for member in z.infolist():
                if not member.filename.startswith(BASE+"/") or ".." in member.filename.split("/"):
                    p.error("unexpected path")
                if member.is_dir():
                    continue
                dest = wd/member.filename
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as out:
                    out.write(z.read(member))
        source = wd/BASE
        if subprocess.check_output(["go", "list", "-m", "all"], cwd=source, env=env).split() != [b"autotask"]:
            p.error("unexpected dependencies")
        exe = wd/"rebuilt"
        subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", exe, "."],
                       cwd=source, env=env, check=True)
        rebuilt = check(exe.read_bytes(), PROGRAM, "rebuilt standard binary")
        with tarfile.open(fileobj=io.BytesIO(package), mode="r:gz") as t:
            entry = t.getmember(BASE+"-linux-amd64/bin/autotask")
            if not entry.isfile() or entry.size != len(rebuilt) or t.extractfile(entry).read() != rebuilt:
                p.error("published binary differs from the rebuild")
        probe = source/"cmd"/"review"/"main.go"
        probe.parent.mkdir()
        probe.write_text(PROBE, encoding="utf-8")
        ui = subprocess.check_output(["go", "run", "-trimpath", "./cmd/review"], cwd=source, env=env)
        check(ui, BUNDLE, "served UI files")
        (wd/"ui.json").write_bytes(ui)
        (wd/"published.tar.gz").write_bytes(package)
        env.update(ZSLMNAS_AUTOTASK_UI=str(wd/"ui.json"), ZSLMNAS_AUTOTASK_ARCHIVE=str(wd/"published.tar.gz"))
        subprocess.run(["go", "test", "-count=1", "-run", "^Test(ReviewedRelease|ReviewedUI|AdminAddOnBoundary)$",
                        "./internal/addon", "./internal/web"], cwd=ROOT, env=env, check=True)
        print("PASS  binary, UI and NAS adapter match the reviewed release")


if __name__ == "__main__":
    main()
