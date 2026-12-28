#!/usr/bin/env python3
"""Local QMP console for scripts/qemu.sh, including headless development."""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import tempfile
import time


def console(directory):
    if os.geteuid() == 0:
        raise SystemExit("run as an ordinary user")
    os.chdir(directory)
    st = os.stat(".")
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise SystemExit("expected a private VM directory")
    if not Path("disk.img").is_file() or not Path("qmp.sock").is_socket():
        raise SystemExit("no running test VM here")
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(20)
    client.connect("qmp.sock")
    stream = client.makefile("rb")
    if "QMP" not in json.loads(stream.readline()):
        raise SystemExit("not a QEMU monitor")

    def call(command, **args):
        client.sendall((json.dumps({"execute": command, "arguments": args}) + "\n").encode())
        for line in stream:
            response = json.loads(line)
            if "error" in response:
                raise SystemExit(response["error"])
            if "return" in response:
                return response["return"]
        raise SystemExit("monitor disconnected")
    call("qmp_capabilities")
    return call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vm", type=Path)
    cmds = parser.add_subparsers(dest="command", required=True)
    cmds.add_parser("status")
    cmds.add_parser("powerdown", help="request orderly ACPI shutdown")
    cmds.add_parser("shot").add_argument("name", help="new .png inside the VM directory")
    cmds.add_parser("key").add_argument("keys", nargs="+", help="QEMU key names e.g. ret tab shift-tab")
    click = cmds.add_parser("click", help="click in 1024 × 768 installer coordinates")
    click.add_argument("x", type=int, choices=range(1024), metavar="X")
    click.add_argument("y", type=int, choices=range(768), metavar="Y")
    args = parser.parse_args()
    qmp = console(args.vm)
    if args.command == "status":
        print(qmp("query-status")["status"])
    elif args.command == "powerdown":
        qmp("system_powerdown")
    elif args.command == "shot":
        if not re.fullmatch(r"[\w-]+\.png", args.name) or os.path.lexists(args.name):
            raise SystemExit("use a new PNG name without a directory")
        qmp("screendump", filename=args.name, format="png")
        print(Path(args.name).resolve())
    elif args.command == "key":
        for key in args.keys:
            keys = [{"type": "qcode", "data": k} for k in key.split("-")]
            qmp("send-key", **{"keys": keys, "hold-time": 80})
            time.sleep(0.22)
    elif args.command == "click":
        # The canvas is letterboxed in the guest's actual framebuffer.
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            path = Path(tmp) / "geometry.png"
            qmp("screendump", filename=str(path), format="png")
            with path.open("rb") as f:
                header = f.read(24)
            width, height = struct.unpack(">II", header[16:24])
        w, h = min(width, height * 1024 // 768), min(height, width * 768 // 1024)
        px = (width - w) // 2 + (args.x + 0.5) * w / 1024
        py = (height - h) // 2 + (args.y + 0.5) * h / 768
        axes = [("x", round(px * 32767 / width)), ("y", round(py * 32767 / height))]
        qmp("input-send-event", events=[
            {"type": "abs", "data": {"axis": axis, "value": value}} for axis, value in axes])
        for pressed in (True, False):
            time.sleep(0.15)
            qmp("input-send-event", events=[
                {"type": "btn", "data": {"down": pressed, "button": "left"}}])


if __name__ == "__main__":
    main()
