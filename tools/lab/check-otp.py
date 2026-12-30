"""Optional independent TOTP symbol round-trip. Run as an ordinary user
with python3 -I and the distribution's libzbar. Public test vectors only.
"""
import base64
import ctypes as c
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote


def binding(name, result, *args):
    func = getattr(lib, "zbar_"+name)
    func.argtypes, func.restype = args, result
    return func


def decode(pixels, scale):
    # Keep the grayscale bytes alive until the native image is released.
    size = len(pixels) * scale
    buf = b"".join(b"".join(bytes([v])*scale for v in row)*scale for row in pixels)
    image = create()
    assert image and len(buf) == size*size
    try:
        image_format(image, int.from_bytes(b"Y800", "little"))
        image_size(image, size, size)
        image_data(image, buf, len(buf), None)
        assert scan(scanner, image) == 1
        symbol = first(image)
        assert symbol
        return symbol_data(symbol).decode("ascii")
    finally:
        release(image)


def check(path, issuer, label, key, side=53):
    assert re.fullmatch(r"(?:M\d+ \d+h\d+v1h-\d+z)+", path)
    pixels = [bytearray([255])*side for _ in range(side)]
    for record in re.findall(r"M(\d+) (\d+)h(\d+)v1h-(\d+)z", path):
        x, y, width, back = map(int, record)
        assert 4 <= x <= side-4-width and 4 <= y <= side-5 and width == back
        pixels[y][x:x+width] = b"\0"*width
    for scale in (3, 4, 6):
        assert decode(pixels, scale) == f"otpauth://totp/{issuer}:{label}?secret={key}&issuer={issuer}"


def exercise():
    root = Path(__file__).resolve().parents[2]
    env = dict(os.environ, GOENV="off", GOTOOLCHAIN="local", GOPROXY="off",
               GOSUMDB="off", GOWORK="off", GOFLAGS="", CGO_ENABLED="0")
    result = subprocess.run(["go", "run", "-mod=readonly", "-trimpath", "-buildvcs=false",
                             "./tools/lab/otpcheck"], cwd=root, env=env, text=True,
                            stdout=subprocess.PIPE, check=True)
    paths = result.stdout.splitlines()
    assert len(paths) == 220
    lines = iter(paths)
    for i in range(100):
        seed = hashlib.sha256(f"public-lab-{i}".encode("ascii")).digest()[:20]
        key = base64.b32encode(seed).decode("ascii")
        check(next(lines), "ZSLM-NAS", "a"+"x"*(i % 31)+"@0123ABCD", key)
        check(next(lines), "ZSLM-Server", "admin@test"+"a"*(i % 19)+".org", key)
        if not i % 10:
            for name in ["仓库 3", "家"*24]:
                n, path = next(lines).split(" ", 1)
                check(path, quote(name), "alice@0123ABCD", key, int(n))
    print("PASS  220 local TOTP symbols at three display scales, independent ZBar decoding")


if __name__ == "__main__":
    if os.geteuid() == 0 or len(sys.argv) != 1 or not __debug__ or not sys.flags.isolated:
        raise SystemExit("usage: python3 -I tools/lab/check-otp.py (as an ordinary user)")
    library = Path("/usr/lib") / sys.implementation._multiarch / "libzbar.so.0"
    if not library.is_file():
        raise SystemExit("This optional check requires the distribution's libzbar.so.0")
    lib = c.CDLL(str(library))
    ptr, num, uint, string = c.c_void_p, c.c_int, c.c_uint, c.c_char_p
    create = binding("image_create", ptr)
    release = binding("image_destroy", None, ptr)
    image_format = binding("image_set_format", None, ptr, c.c_ulong)
    image_size = binding("image_set_size", None, ptr, uint, uint)
    image_data = binding("image_set_data", None, ptr, string, c.c_ulong, ptr)
    scan = binding("scan_image", num, ptr, ptr)
    first = binding("image_first_symbol", ptr, ptr)
    symbol_data = binding("symbol_get_data", string, ptr)
    config = binding("image_scanner_set_config", num, ptr, num, num, num)
    scanner = binding("image_scanner_create", ptr)()
    assert scanner
    try:
        assert config(scanner, 0, 0, 0) == 0
        assert config(scanner, 64, 0, 1) == 0  # only QR
        exercise()
    finally:
        binding("image_scanner_destroy", None, ptr)(scanner)
