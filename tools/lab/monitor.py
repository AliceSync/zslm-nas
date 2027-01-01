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
    def wait_for_shutdown(expected):
        # -no-reboot makes both ACPI outcomes terminate the VM. The QMP
        # reason distinguishes a guest reboot from an actual power-off.
        client.settimeout(100)
        for line in stream:
            message = json.loads(line)
            if message.get("event") == "SHUTDOWN":
                reason = message["data"].get("reason")
                if reason != expected:
                    raise SystemExit(f"expected {expected}, got {reason}")
                return
        raise SystemExit("no guest shutdown event")

    call("qmp_capabilities")
    call.wait_for_shutdown = wait_for_shutdown
    return call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vm", type=Path)
    cmds = parser.add_subparsers(dest="command", required=True)
    cmds.add_parser("status")
    cmds.add_parser("powerdown", help="request orderly ACPI shutdown")
    cmds.add_parser("shot").add_argument("name", help="new .png inside the VM directory")
    cmds.add_parser("key").add_argument("keys", nargs="+", help="QEMU key names e.g. ret tab shift-tab")
    cmds.add_parser("unplug", help="disconnect the installer after disk verification").add_argument("kind", choices=("cd", "usb"))
    finish = cmds.add_parser("finish", help="test the installer's final button and verify the guest exit")
    finish.add_argument("choice", choices=("reboot", "off"))
    click = cmds.add_parser("click", help="click in 1024 × 768 installer coordinates")
    click.add_argument("x", type=int, choices=range(1024), metavar="X")
    click.add_argument("y", type=int, choices=range(768), metavar="Y")
    args = parser.parse_args()
    qmp = console(args.vm)
    if args.command == "status":
        print(qmp("query-status")["status"])
    elif args.command == "powerdown":
        qmp("system_powerdown")
    elif args.command == "unplug":
        if args.kind == "usb":
            qmp("device_del", id="installstick")
        else:
            qmp("eject", id="installcd")
        for _ in range(30):
            time.sleep(0.1)
            if not any(v.get("device") == "media" and v.get("inserted") for v in qmp("query-block")):
                break
        else:
            raise SystemExit("installation medium still connected")
    elif args.command == "shot":
        if not re.fullmatch(r"[\w-]+\.png", args.name) or os.path.lexists(args.name):
            raise SystemExit("use a new PNG name without a directory")
        qmp("screendump", filename=args.name, format="png")
        print(Path(args.name).resolve())
    elif args.command in ("key", "finish"):
        finish = args.command == "finish"
        keys_to_send = (["ret"] if args.choice == "reboot" else ["left", "ret"]) if finish else args.keys
        for key in keys_to_send:
            keys = [{"type": "qcode", "data": k} for k in key.split("-")]
            qmp("send-key", **{"keys": keys, "hold-time": 80})
            time.sleep(0.22)
        if finish:
            qmp.wait_for_shutdown("guest-reset" if args.choice == "reboot" else "guest-shutdown")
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
