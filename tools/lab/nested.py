"""Install our own release as a guest of a disposable, isolated NAS."""
import ipaddress
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def prepare(args, wd, checked_copy, require):
    iso, digest = args.nested
    require(Path(iso).suffix == ".iso", "supply the same release's installer ISO")
    checked_copy(Path(iso), digest, wd/"install.iso")
    refs = wd/"reference"
    if args.reference:
        refs.mkdir(mode=0o700)
        for stage in ("welcome", "network", "disk", "confirm", "finish", "failure"):
            name = stage+".png"
            (refs/name).write_bytes((args.reference/name).read_bytes())
    else:
        subprocess.run([ROOT/"scripts/build-installer.sh", wd/"ui"], check=True)
        subprocess.run([wd/"ui/installer", "--preview", refs], check=True)
    subprocess.run(["sh", "-ec", '. ./scripts/offline.sh; go build -trimpath -o "$1" ./tools/lab/framecheck',
                    "framecheck", wd/"framecheck"], check=True, cwd=ROOT)


def test(g, wd, digest, require, wait_for):
    host = g.api("host?op=vms")
    require(host["features"]["libvirt"] and not host.get("vms"), "expected unused libvirt host")
    print("OK empty lab host, KVM", bool(host["features"].get("kvm")))
    pool = g.create("vmdata", "single", ["vda"])
    with (wd/"install.iso").open("rb") as src:
        g.api("files?path=/vmdata/install.iso", src)
    print("OK uploaded verified ISO to private NAS")
    g.browser_view("nested", cwd=wd, digest=digest, fsid=pool["fsid"])
    v, = g.api("host?op=vms")["vms"]
    require(v["name"] == "nested" and v["sha256"] == digest and not v["iso"] and
            v.get("network") and v["nic"] == "virtio" and v["state"] == "running" and len(v["disks"]) == 1 and
            v["disks"][0]["fsid"] == pool["fsid"], "guest identity or eject mismatch")
    g.host("unmount", 400, name="vmdata")
    net = g.api("host?op=vm-network")["vmNetwork"]
    require(net["subnet"] == "192.168.122.0/24" and net["active"] and net["ports"] == 1, "isolated lab NAT")
    mac = "52:54:00:"+":".join(v["uuid"][i:i+2] for i in (0, 2, 4))

    def lease():
        listing = g.sudo("LC_ALL=C virsh domifaddr zslmnas-nested --source lease")
        for row in listing.splitlines():
            fields = row.split()
            if len(fields) == 4 and fields[1] == mac and fields[2] == "ipv4":
                addr = ipaddress.IPv4Interface(fields[3]).ip
                require(addr in ipaddress.ip_network(net["subnet"]) and int(addr) % 256 in range(2, 255),
                        "unexpected DHCP lease")
                return str(addr)
        return None

    addr = wait_for(lease, "isolated guest DHCP", 90)
    # First certificate of this private, just-installed guest only. Bind the
    # subsequent anonymous GET to the exact self-signed certificate.
    response = g.sudo(r"""
umask 077
leaf=$(mktemp /run/nested-leaf.XXXXXX)
trap 'rm -f -- "$leaf"' EXIT
addr="""+addr+r"""
timeout 10 openssl s_client -connect "$addr:443" </dev/null 2>/dev/null | openssl x509 -out "$leaf"
openssl x509 -in "$leaf" -outform DER | sha256sum
printf 'GET /api/session HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n' "$addr" |
    timeout 10 openssl s_client -quiet -connect "$addr:443" -verify_return_error -CAfile "$leaf" -no-CApath -no-CAstore 2>/dev/null
""")
    fingerprint, _, response = response.partition("\n")
    require(re.fullmatch(r"[0-9a-f]{64}  -", fingerprint), "nested certificate digest")
    header, _, body = response.partition("\n\n")
    require(re.match(r"HTTP/1\.[01] 200 ", header), "inner guest HTTPS")
    session = json.loads(body)
    require(session["setup"] and session["managed"] and not session.get("role") and not session.get("demo"),
            "first setup missing")
    print("OK isolated DHCP lease, pinned HTTPS and first registration on the installed guest")
    ident = dict(name=v["name"], token=v["uuid"], revision=v["revision"])
    g.host("vm", action="shutdown", **ident)
    wait_for(lambda: g.api("host?op=vms")["vms"][0]["state"] == "shut off", "ACPI shutdown", 150)
    # Prove that a mapped TCP connection reaches exactly the installed
    # guest. There is no listener on a real LAN or a route out of QEMU.
    g.passt_route()
    mapping = dict(protocol="tcp", address="127.0.0.1", listen=18443, guest=443)
    cfg = dict(v, link="passt", forwards=[mapping])
    g.host("vm", action="configure", name=v["name"], hardware=cfg)
    mapped, = g.api("host?op=vms")["vms"]
    require(mapped["link"] == "passt" and mapped["forwards"] == [mapping], "wrong mapping")
    ident["revision"] = mapped["revision"]
    g.host("vm", action="start", **ident)

    def mapped_web():
        answer = g.sudo(r"""
umask 077
leaf=$(mktemp /run/passt-leaf.XXXXXX)
trap 'rm -f -- "$leaf"' EXIT
timeout 5 openssl s_client -connect 127.0.0.1:18443 </dev/null 2>/dev/null |
    openssl x509 -out "$leaf" 2>/dev/null || exit 0
openssl x509 -in "$leaf" -outform DER | sha256sum
printf 'GET /api/session HTTP/1.0\r\nHost: 127.0.0.1:18443\r\nConnection: close\r\n\r\n' |
    timeout 10 openssl s_client -quiet -connect 127.0.0.1:18443 -verify_return_error -CAfile "$leaf" -no-CApath -no-CAstore 2>/dev/null
""")
        if not answer:
            return False
        head, _, body = answer.partition("\n\n")
        require(head.startswith(fingerprint+"\nHTTP/1.") and " 200 " in head, "unrelated passt endpoint")
        return json.loads(body).get("setup")

    wait_for(mapped_web, "mapped nested HTTPS", 520)
    print("PASS  passt TCP from host loopback to installed guest with matching certificate and setup page")

    # QMP powerdown is the outer test VM's ACPI power button, independent
    # of the NAS Web guard. Keep only this disposable guest's journal so we
    # can distinguish a successful libvirt shutdown from a forced stop.
    g.sudo(r"""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
systemctl is-active --quiet libvirt-guests.service
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal
journalctl --flush
journalctl --sync
""")
    g.cold_boot()
    report = g.sudo("journalctl -b -1 --no-pager -o cat -u libvirt-guests.service")
    require("Shutdown of guest zslmnas-nested complete." in report and "Can't connect" not in report,
            "missing orderly libvirt shutdown on ACPI power button: "+report[-600:])
    wait_for(lambda: (g.pool("vmdata") or {}).get("mounted"), "VM data pool after host cold boot", 180)
    saved, = g.api("host?op=vms")["vms"]
    require(saved["uuid"] == v["uuid"] and saved["state"] == "shut off" and
            saved["forwards"] == [mapping] and saved["disks"][0]["fsid"] == pool["fsid"],
            "guest identity, disk or mapping changed on host reboot")
    g.passt_route()
    ident["revision"] = saved["revision"]
    g.host("unmount", name="vmdata")
    g.host("delete-plan", 400, name="vmdata")
    g.host("vm", 400, action="start", **ident)
    g.host("mount", name="vmdata")
    print("PASS  VM holds its running disk, offline maintenance when shut down, no start on missing pool")
    g.host("vm", action="start", **ident)
    wait_for(mapped_web, "same installed guest after host power cycle", 520)
    print("PASS  outer ACPI shutdown waited for libvirt, original nested guest and TLS recovered")
    g.host("vm", action="shutdown", **ident)
    wait_for(lambda: g.api("host?op=vms")["vms"][0]["state"] == "shut off", "mapped guest shutdown", 150)
    g.host("vm", action="delete", confirm="DELETE nested", **ident)
    require(not g.api("host?op=vms").get("vms"), "guest not removed")
    net = g.api("host?op=vm-network")["vmNetwork"]
    require(net["ports"] == 0, "guest network port left behind")
    if net["active"]:
        g.host("vm-network", name="default", action="stop", token=net["token"])
    # The uploaded installer is independent of the guest and its private
    # disks. Pool removal must be refused both before and after trashing it.
    iso = "/vmdata/install.iso"
    require(g.api("stat?path="+iso)["size"] == (wd/"install.iso").stat().st_size,
            "guest deletion removed the original installer")
    g.host("delete-plan", 400, name="vmdata")
    g.release_file(iso)
    g.remove("vmdata")
    print("PASS  original ISO retained, pool protected until trash purge")
    print("PASS  Web VNC ISO installation, hard disk boot, console, ACPI and guest removal")
