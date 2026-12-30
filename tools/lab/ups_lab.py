"""A real Debian NUT device and an isolated TLS endpoint in disposable QEMU."""
from pathlib import Path
import subprocess

INSTALL = Path(__file__).with_name("signed_main.sh").read_text() + r"""
apt_lab -y --no-install-recommends --no-remove install nut-server python3 openssl
test -z "$(dpkg --audit)"
test -z "$(ss -ltnH 'sport = :3493')"
test -x /usr/lib/nut/usbhid-ups
systemd-analyze verify zslm-nas-ups.service
d=/run/zslm-test-nut
mkdir -m 755 "$d"
install -d -o nut -g nut -m 700 "$d/state"
cd "$d"
printf '[rack]\n driver = dummy-ups\n port = rack.dev\n mode = dummy-once\n' >ups.conf
printf 'ups.status: OL\nbattery.charge: 83\nbattery.runtime: 925\nups.load: 17\n' >rack.dev
printf 'LISTEN 127.0.0.1 3493\nSTATEPATH %s/state\n' "$d" >upsd.conf
touch upsd.users
chmod 644 ups.conf rack.dev upsd.conf upsd.users
start_lab() {
 unit=$1
 shift
 systemd-run -q --unit="test-nut-$unit" -p User=nut -p Group=nut -p WorkingDirectory="$d/state" \
   -E NUT_CONFPATH="$d" -E NUT_STATEPATH="$d/state" -E NUT_ALTPIDPATH="$d/state" "$@"
}
start_lab driver /usr/lib/nut/dummy-ups -F -a rack
sleep 2
start_lab server /usr/lib/nut/upsd -F
sleep 2
upsc rack@127.0.0.1 ups.status
python3 -I - <<'PY'
import socket
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(5)
    s.connect('/run/zslm-test-nut/state/dummy-ups-rack')
    s.sendall(b'DUMPALL\n')
    data = b''
    while len(data) < 131072 and b'DUMPDONE\n' not in data:
        part = s.recv(4096)
        if not part:
            break
        data += part
    assert b'SETINFO ups.status "OL"\n' in data and b'DUMPDONE\n' in data and b'DATASTALE\n' not in data
PY
"""

# This test server only speaks STARTTLS and LIST VAR rack. It is never
# copied to the appliance package. Its key and CA live only on guest tmpfs.
TLS_LAB = r"""
set -eu
cd /run/zslm-test-nut
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
openssl req -new -nodes -x509 -days 1 -newkey ed25519 -keyout server.key -out cert.pem \
 -subj /CN=ups.test -addext subjectAltName=DNS:ups.test -addext basicConstraints=critical,CA:TRUE >/dev/null 2>&1
chown nut:nut server.key
chmod 600 server.key
cat >test.py <<'PY'
import socket
import ssl
from pathlib import Path

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain("cert.pem", "server.key")
with socket.create_server(("127.0.0.1", 3493)) as listener:
    for _ in range(100):
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(3)
            try:
                if conn.makefile("rb").readline(64) != b"STARTTLS\n":
                    continue
                conn.sendall(b"OK STARTTLS\n")
                with ctx.wrap_socket(conn, server_side=True) as peer:
                    if peer.makefile("rb").readline(64) != b"LIST VAR rack\n":
                        continue
                    mode = b"OB LB" if Path("outage").exists() else b"OL"
                    peer.sendall(b'BEGIN LIST VAR rack\nVAR rack ups.status "'+mode+b'"\nEND LIST VAR rack\n')
            except OSError:
                pass
PY
chmod 644 cert.pem test.py
systemd-run -q --unit=test-nut-tls -p User=nut -p Group=nut -p WorkingDirectory="$PWD" /usr/bin/python3 -I test.py
sleep 1
cat cert.pem
"""


# A feature-only UPS on the in-kernel dummy host controller. Bind only the
# synthetic UDC inside our disposable VM. No physical USB ports participate.
# The HID paths are UPS.PowerSummary.{PresentStatus.*,RemainingCapacity}.
USB_LAB = r'''
set -eu
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
test -d /run/zslm-test-nut
test ! -e /dev/hidg0
test ! -d /sys/module/dummy_hcd
modprobe libcomposite
modprobe dummy_hcd num=1
test -d /sys/class/udc/dummy_udc.0
mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config
cd /sys/kernel/config/usb_gadget
mkdir test-ups
cd test-ups
echo 0x051d >idVendor
echo 0x0002 >idProduct
mkdir strings/0x409 configs/c.1 functions/hid.ups
echo ZSLM-Test >strings/0x409/manufacturer
echo Lab-UPS >strings/0x409/product
echo 123456 >strings/0x409/serialnumber
echo 0xc0 >configs/c.1/bmAttributes
echo 0 >functions/hid.ups/subclass
echo 0 >functions/hid.ups/protocol
echo 8 >functions/hid.ups/report_length
python3 -I - <<'PY'
from pathlib import Path
# Power Device / UPS, Power Summary, Present Status (AC, discharge and
# low capacity), followed by charge in percent. No input or output reports.
Path("functions/hid.ups/report_desc").write_bytes(bytes.fromhex("""
 05 84 09 04 a1 01 09 24 a1 00 09 02 a1 02
 05 85 85 01 15 00 25 01 75 08 95 03
 09 d0 09 45 09 42 b1 02 c0
 85 02 15 00 25 64 75 08 95 01 09 66 b1 02 c0 c0
"""))
PY
ln -s "$PWD/functions/hid.ups" configs/c.1/
echo dummy_udc.0 >UDC
udevadm settle --timeout=10
test -c /dev/hidg0
cat >/run/zslm-test-nut/sample.py <<'PY'
import fcntl
import struct
import sys

# linux/usb/g_hid.h: GADGET_HID_WRITE_GET_REPORT for amd64. Retain the
# latest constant response until we change it or disconnect the device.
packet = struct.Struct("<BBH64s4x")
store = (1 << 30) | (packet.size << 16) | (ord("g") << 8) | 0x42
power = {"online": b"\x01\x01\x00\x00", "battery": b"\x01\x00\x01\x01"}[sys.argv[1]]
with open("/dev/hidg0", "r+b", buffering=0) as dev:
    for report in (power, bytes([2, 78])):
        fcntl.ioctl(dev, store, packet.pack(report[0], 0, len(report), report))
PY
python3 -I /run/zslm-test-nut/sample.py online
sleep 2
udevadm settle --timeout=10
'''


def usb_test(g, current, change, require, wait_for):
    g.sudo(USB_LAB)
    devices = wait_for(lambda: current().get("devices"), "virtual USB UPS", 25)
    require(len(devices) == 1 and devices[0]["id"] == "051d:0002", "unexpected UPS identity")
    change(dict(mode="usb", usb="051d:0003"), 400)
    source = dict(mode="usb", usb=devices[0]["id"])
    change(source)
    reading = wait_for(lambda: current().get("reading"), "USB status via usbhid-ups", 55)
    require(not reading["battery"] and not reading["low"] and reading["charge"] == 78, "USB mains status")
    g.sudo(r"""
test "$(systemctl show -p User --value zslm-nas-ups)" = nut
systemctl is-active --quiet zslm-nas-ups
test -S /run/zslm-nas-ups/usbhid-ups-zslm
python3 -I /run/zslm-test-nut/sample.py battery
""")
    wait_for(lambda: current().get("reading", {}).get("low"), "low battery via USB", 55)
    require(current()["reading"]["battery"], "USB still online")
    change(dict(source, shutdown=True), 400)
    g.sudo("echo '' >/sys/kernel/config/usb_gadget/test-ups/UDC; udevadm settle --timeout=10")
    wait_for(lambda: current().get("warning") and not current().get("reading"), "USB disconnect", 35)
    change(dict(mode="off"))
    g.sudo("test ! -e /run/zslm-nas-ups-conf/ups.conf; ! systemctl is-active --quiet zslm-nas-ups")
    print("OK virtual USB HID UPS, isolated usbhid-ups driver, mains, low battery, arming refused and disconnect")


def test(g, archive, manifest, require, wait_for):
    g.transfer_archive(archive, manifest)

    def current():
        return g.api("host?op=ups")["ups"]

    def change(policy, expected=200, token=None):
        return g.host("ups", expected, token=token or current()["token"], action="save", ups=policy,
                      confirm="UPS-SHUTDOWN" if policy.get("shutdown") else "")

    initial = current()
    require(initial["policy"]["mode"] == "off", "automatic UPS policy was not off")
    try:
        g.sudo(INSTALL)
        require(current()["driver"], "NUT USB driver missing after package installation")
        plain = dict(mode="network", name="rack", host="127.0.0.1")
        change(dict(plain, host="8.8.8.8"), 400)
        change(dict(plain, shutdown=True), 400)
        value = change(plain)["ups"]["reading"]
        require(value["status"] == "OL" and value["charge"] == 83 and value["runtime"] == 925, "invalid NUT data")
        change(plain, 400, initial["token"])
        print("OK signed Debian dummy-ups, local driver socket and upsd telemetry, revision and unsafe endpoint checks")
        g.sudo("printf 'ups.status: OB LB\\nbattery.charge: 5\\n' >/run/zslm-test-nut/rack.dev")
        wait_for(lambda: current().get("reading", {}).get("low"), "battery alarm", 40)
        g.sudo("systemctl stop test-nut-server test-nut-driver")
        wait_for(lambda: current().get("warning") and not current().get("reading"), "stale status", 40)
        change(dict(mode="off"))
        print("OK simulated outage without shutdown, disconnect suppresses stale readings")
        usb_test(g, current, change, require, wait_for)
        ca = g.sudo(TLS_LAB)
        tls = dict(plain, tls=True, ca=ca, server="ups.test")
        change(dict(tls, server="wrong.test"), 400)
        change(dict(tls, shutdown=True), 400)
        change(tls)
        change(dict(tls, shutdown=True, delay=90))
        require(current()["policy"]["shutdown"], "UPS not armed")
        g.sudo("touch /run/zslm-test-nut/outage")
        wait_for(lambda: current().get("reading", {}).get("low"), "authenticated battery alarm", 30)
        print("OK trusted NUT TLS, rejected wrong name, monitored before arming, first low sample still online")
    except (subprocess.SubprocessError, SystemExit, KeyError):
        print(g.sudo("journalctl --no-pager -b -u test-nut-driver -u test-nut-server -u test-nut-tls "
                     "-u zslm-nas-ups -u zslm-nas-agent -n 32 | tail -c 2800"))
        raise
