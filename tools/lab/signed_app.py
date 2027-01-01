"""Build and check a private GNAPP/2 publishing directory without network access."""

import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile


def require(value, detail):
    if not value:
        raise SystemExit(detail)


def test(work):
    root = Path(__file__).resolve().parents[2]
    subprocess.run([root / "scripts/example-store.sh", work], cwd=root, check=True, timeout=600)
    public = work / "public"
    expected = {"catalog.json", "pocket-notes/0.9.0.gnapp"}
    files = {str(p.relative_to(public)) for p in public.rglob("*") if p.is_file()}
    require(files == expected, "unexpected catalog files")
    require(not any(p.is_symlink() for p in work.rglob("*")), "unexpected symbolic link")
    for key in ("catalog.key", "publisher.key"):
        require(stat.S_IMODE((work / key).stat().st_mode) == 0o600, "unsafe key permissions")
    catalog = public / "catalog.json"
    entry = json.loads(catalog.read_bytes())["catalog"]["items"][0]
    bundle = (public / "pocket-notes/0.9.0.gnapp").read_bytes()
    require(entry["digest"] == hashlib.sha256(bundle).hexdigest() and entry["size"] == len(bundle),
            "package digest or length mismatch")
    require(entry["manifest"]["id"] == "pocket-notes" and entry["notes"], "missing metadata")
    require(bundle.startswith(b"GNAPP\x00\x02\n"), "wrong package format")

    def reject(*args):
        r = subprocess.run([work / "gnapp", "v2", *args], cwd=work,
                           capture_output=True, timeout=30)
        require(r.returncode == 1, "invalid or untrusted content accepted")

    pub = (work / "publisher.pub").read_text().split()[1]
    require(pub == entry["manifest"]["key"], "unexpected publisher")
    reject("catalog-check", "-public", pub, catalog)
    changed = work / "modified.gnapp"
    changed.write_bytes(bundle[:-1] + bytes([bundle[-1] ^ 1]))
    reject("inspect", changed)
    print("PASS  GNAPP/2 offline packaging, role separation, private key modes and tamper rejection")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="zslm-store-") as tmp:
        test(Path(tmp) / "example")
