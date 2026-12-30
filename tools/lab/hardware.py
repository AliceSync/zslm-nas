"""Exercise the VM API against libvirt inside the disposable QEMU guest."""
import hashlib


def test(g, require, wait_for):
    empty_cd = bytearray(65536)
    empty_cd[32768:32775] = b"\x01CD001\x01"
    path = "/local/check.iso"
    g.api("files?path="+path, bytes(empty_cd))

    spec = dict(name="trial", cpus=1, memory=512, disks=[dict(size=4)], tablet=True)
    image = g.api("host?op=vms")
    require(image["features"]["libvirt"] and not image.get("vms"), "need fresh lab host with libvirt")
    g.api("install", dict(vm=dict(spec, sha256="f"*64), path=path), 400)
    require(not g.api("host?op=vms").get("vms"), "bad digest left guest behind")
    def network():
        return g.api("host?op=vm-network")["vmNetwork"]

    def change(action, expected=200, prior=None):
        info = prior or network()
        return g.host("vm-network", expected, name="default", action=action, token=info["token"])

    offline = network()
    require(offline["subnet"] == "192.168.122.0/24" and not offline["active"] and not offline["ports"] and
            not offline["autostart"], "expected untouched Debian NAT")
    change("enable", 400)
    change("start")
    change("stop", 400, offline)
    change("enable")
    require(network()["active"] and network()["autostart"], "NAT settings not applied")
    print("OK opt-in NAT, inactive autostart and stale requests refused")
    g.api("install", dict(vm=spec, path=path))

    def current(state=None):
        v, = g.api("host?op=vms")["vms"]
        require(v["name"] == "trial" and v["sha256"] == hashlib.sha256(empty_cd).hexdigest(),
                "automatic digest or VM identity incorrect")
        return v if not state or v["state"] == state else None

    def control(action, expected=200, **kw):
        if action != "configure":
            identity = current()
            kw.setdefault("token", identity["uuid"])
            kw.setdefault("revision", identity["revision"])
        return g.host("vm", expected, name="trial", action=action, **kw)

    running = wait_for(lambda: current("running"), "guest start")
    control("configure", 400, hardware=running)
    control("destroy")
    v = wait_for(lambda: current("shut off"), "guest off")
    require(v["disks"][0]["format"] == "raw" and v["revision"] == 1, "defaults")
    print("OK ISO digest optional and checked, live edit rejected")

    devices = ["vda", "vdb", "vdc"]
    g.create("vmdata", "5", devices)
    wait_for(lambda: g.healthy(name="vmdata", devices=devices), "VM data pool ready", 600)
    extra = dict(pool="vmdata", size=1, format="qcow2", bus="scsi", cache="writethrough")
    cfg = dict(v, cpus=2, rng=True, balloon=True, tablet=False, video="virtio", network=True, nic="e1000e",
               disks=v["disks"]+[extra, dict(size=1, bus="sata", format="qcow2")])
    control("configure", hardware=cfg)
    control("configure", 400, hardware=v)
    changed = current()
    require(len(changed["disks"]) == 3 and changed["disks"][1]["fsid"] == g.pool("vmdata")["fsid"],
            "pool not bound")
    xml = g.sudo("virsh dumpxml zslmnas-trial --inactive")
    for token in ["virtio-scsi", "disk-01.raw", "disk-02.qcow2", "disk-03.qcow2",
                  "bus='sata'", "bus='scsi'", "bus='virtio'", "type='virtio'", "writethrough", "<rng ", "network='default'", "type='e1000e'"]:
        require(token in xml, "missing configured device "+token)
    control("start")
    wait_for(lambda: current("running"), "start after edits")
    require(network()["ports"] == 1, "guest did not attach to default network")
    change("stop", 400)
    require(network()["active"], "busy guest network went offline")
    control("eject")
    require(not current()["iso"], "CD still in drive")
    control("destroy")
    v = wait_for(lambda: current("shut off"), "second power off")
    print("OK RAW, QCOW2, RAID5 data drive, SATA, VirtIO, SCSI, video, RNG and ISO eject")

    def remove_disk(v, expected):
        control("delete-disk", expected, slot=2, revision=v["revision"], token=v["uuid"],
                confirm="DELETE trial/2")

    remove_disk(v, 400)
    g.host("unmount", 400, name="vmdata")
    detached = dict(v, disks=[v["disks"][0], dict(v["disks"][1], detached=True), v["disks"][2]])
    control("configure", hardware=detached)
    g.host("unmount", 400, name="vmdata")
    require("disk-02.qcow2" not in g.sudo("virsh dumpxml zslmnas-trial --inactive"), "detach")
    remove_disk(v, 400)
    control("configure", hardware=dict(current(), disks=v["disks"], iso=True))
    control("configure", hardware=dict(current(), disks=detached["disks"]))
    remove_disk(current(), 200)
    require([d["slot"] for d in current()["disks"]] == [1, 3], "other disk changed")
    g.remove("vmdata")
    control("start")
    wait_for(lambda: current("running"), "start with removed disk")
    control("destroy")
    wait_for(lambda: current("shut off"), "final power off")
    control("delete", 400, confirm="DELETE trial", revision=1)
    control("delete", confirm="DELETE trial")
    require(not g.api("host?op=vms").get("vms"), "VM still registered")
    g.cold_boot()
    require(wait_for(lambda: network()["active"], "NAT after boot") and not network()["ports"], "network not restored")
    change("disable")
    change("stop")
    require(not network()["active"] and not network()["autostart"], "network not stopped")
    print("PASS  libvirt E1000E, live port protection, network autostart and disable")
    print("PASS  libvirt VM hardware, stale edit rejected, detach, reattach, protected pool and removal")
