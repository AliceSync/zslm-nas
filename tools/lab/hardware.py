"""Exercise the VM API against libvirt inside the disposable QEMU guest."""
import hashlib
import secrets


def test(g, require, wait_for):
    empty_cd = bytearray(65536)
    empty_cd[32768:32775] = b"\x01CD001\x01"
    path = "/scratch/check.iso"
    g.api("files?path="+path, bytes(empty_cd))

    spec = dict(name="trial", cpus=1, memory=512, disks=[dict(size=4, image="系统/引导盘")], tablet=True)
    image = g.api("host?op=vms")
    require(image["features"]["libvirt"] and not image.get("vms"), "need fresh lab host with libvirt")
    g.api("install", dict(vm=spec, path=path), 400)
    g.api("install", dict(vm=dict(spec, disks=[dict(size=4, pool="local")]), path=path), 400)
    old = g.inventory()["appStorage"]["token"]
    g.host("app-storage", action="vm", name="scratch", token=old)
    g.api("install", dict(vm=dict(spec, allocation=old), path=path), 400)
    spec["allocation"] = g.inventory()["appStorage"]["token"]
    g.api("install", dict(vm=dict(spec, disks=[dict(size=4, image="../outside")]), path=path), 400)
    require(not g.api("host?op=vms").get("vms"), "unsafe path left guest behind")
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
    if image["features"].get("uefi"):
        spec["firmware"] = "uefi"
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
    # A paused domain also owns its disks. Exercise the real agent's guard,
    # including removal of the browser watch when the reboot was refused.
    g.sudo("virsh suspend zslmnas-trial")
    wait_for(lambda: current("paused"), "guest paused")
    ticket = secrets.token_hex(24)
    for request in (dict(action="reboot", confirm="REBOOT", watch=ticket),
                    dict(action="poweroff", confirm="POWEROFF")):
        result = g.api("power", request, 400)
        require("关闭所有运行中或暂停的虚拟机" in result.get("error", ""), "wrong power rejection")
        paused = current("paused")
        require(paused and paused["uuid"] == running["uuid"], "paused guest changed")
        g.api("reboot-status", expected=404, watch=ticket)
    g.sudo("virsh resume zslmnas-trial")
    wait_for(lambda: current("running"), "guest resumed")
    print("PASS  paused guest blocks reboot and shutdown, watch cleared, original guest resumed")
    control("destroy")
    v = wait_for(lambda: current("shut off"), "guest off")
    require(v["disks"][0]["format"] == "raw" and v["revision"] == 1, "defaults")
    require(v["disks"][0]["pool"] == "scratch", "failed to inherit VM location")
    bindings = g.api("host?op=inventory&name=bindings")["appStorage"]["bindings"]
    require(any("trial" in d["id"] and d["pool"] == "scratch" and d["available"] for d in bindings),
            "missing VM media and disk registration")
    base = "/srv/zslm-nas/scratch/system/vm/"+v["uuid"]
    g.sudo('test -f '+base+'/boot.iso; test -f '+base+'/系统/引导盘.raw')
    print("OK VM policy required, ISO and system disk pinned to scratch, digest measured internally, live edit rejected")

    devices = ["vda", "vdb", "vdc"]
    g.create("vmdata", "5", devices)
    wait_for(lambda: g.healthy(name="vmdata", devices=devices), "VM data pool ready", 600)
    extra = dict(pool="vmdata", size=1, format="qcow2", bus="scsi", cache="writethrough",
                 image="project/office/data 02", discard=True, io="threads", limitMiB=32)
    cfg = dict(v, cpus=2, rng=True, balloon=True, tablet=False, video="virtio", network=True, nic="e1000e",
               boot="cdrom", clock="localtime", sockets=2, threads=1, agent=True, serial=True, usb="qemu-xhci",
               disks=v["disks"]+[extra, dict(size=1, bus="sata", format="qcow2", image="系统/归档/临时盘")])
    control("configure", 400, hardware=dict(cfg, sockets=3))
    control("configure", 400, hardware=dict(cfg, disks=cfg["disks"]+[extra]))
    control("configure", hardware=cfg)
    control("configure", 400, hardware=v)
    changed = current()
    require(len(changed["disks"]) == 3 and changed["disks"][2]["pool"] == "scratch"
            and changed["disks"][1]["fsid"] == g.pool("vmdata")["fsid"],
            "pool not bound")
    xml = g.sudo("virsh dumpxml zslmnas-trial --inactive")
    for token in ["virtio-scsi", "系统/引导盘.raw", "project/office/data 02.qcow2", "系统/归档/临时盘.qcow2",
                  "sockets='2'", "discard='unmap'", "<total_bytes_sec>33554432", "org.qemu.guest_agent.0", "qemu-xhci",
                  "offset='localtime'",
                  "bus='sata'", "bus='scsi'", "bus='virtio'", "type='virtio'", "writethrough", "<rng ", "network='default'", "type='e1000e'"]:
        require(token in xml, "missing configured device "+token)
    if spec.get("firmware") == "uefi":
        require("OVMF_CODE_4M.fd" in xml and "_VARS.fd" in xml, "OVMF and NVRAM not in domain")
    control("start")
    wait_for(lambda: current("running"), "start after edits")
    g.host("unmount", 400, name="vmdata")
    g.sudo("virsh suspend zslmnas-trial")
    wait_for(lambda: current("paused"), "paused on data disk")
    g.host("unmount", 400, name="vmdata")
    g.sudo("virsh resume zslmnas-trial")
    wait_for(lambda: current("running"), "resumed on data disk")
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

    # A freshly shut down domain with external autostart is not idle.
    # A truly stopped domain can go offline, but its images must survive.
    remove_disk(v, 400)
    g.sudo("virsh autostart zslmnas-trial")
    g.host("unmount", 400, name="vmdata")
    g.sudo("virsh autostart --disable zslmnas-trial")
    g.host("unmount", name="vmdata")
    g.host("delete-plan", 400, name="vmdata")
    control("start", 400)
    require(current("shut off"), "offline pool allowed startup")
    g.host("mount", name="vmdata")
    detached = dict(v, disks=[v["disks"][0], dict(v["disks"][1], detached=True), v["disks"][2]])
    control("configure", hardware=detached)
    g.host("unmount", name="vmdata")
    g.host("delete-plan", 400, name="vmdata")
    control("start", 400)
    remove_disk(current(), 400)
    g.host("mount", name="vmdata")
    print("PASS  running, paused and autostart guests block unmount; attached and detached disks survive offline maintenance")
    require("data 02.qcow2" not in g.sudo("virsh dumpxml zslmnas-trial --inactive"), "detach")
    remove_disk(v, 400)
    control("configure", hardware=dict(current(), disks=v["disks"], iso=True))
    control("configure", hardware=dict(current(), disks=detached["disks"]))
    remove_disk(current(), 200)
    require([d["slot"] for d in current()["disks"]] == [1, 3], "other disk changed")
    g.remove("vmdata")
    virtual_lans(g, current, control, require, wait_for)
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

def virtual_lans(g, current, control, require, wait_for):
    """Use only libvirt and guests inside the guarded QEMU hardware lab."""
    def invoke(action, options=None, expected=200, name="qa", stale=None):
        attrs = dict(action=action, name=name)
        if action != "create":
            state = stale or g.api("host?op=vm-network&name="+name)["vmNetwork"]
            attrs["token"] = state["token"]
        if options is not None:
            attrs["network"] = options
        return g.host("vm-network", expected, **attrs)

    base = dict(mode="isolated", subnet="10.177.65.0/24", gateway="10.177.65.1",
                start="10.177.65.30", end="10.177.65.90")
    invoke("create", dict(base, start=base["gateway"]), 400)
    fresh = invoke("create", base)["vmNetwork"]
    require(fresh["mode"] == "isolated" and not fresh["active"], "isolation or default state")
    invoke("create", base, 400, name="overlap")
    invoke("start")
    invoke("stop", expected=400, stale=fresh)
    v = current()
    control("configure", hardware=dict(v, link="vnet:qa", extraNICs=[dict(source="default", slot=3, model="virtio")]))
    control("start")
    wait_for(lambda: current("running"), "attached isolated machine")
    state = g.api("host?op=vm-networks")["vmNets"]
    require(next(s for s in state["items"] if s["name"] == "qa")["ports"] == 1, "isolated interface not attached")
    require("network='zslmnas-qa'" in g.sudo("virsh dumpxml zslmnas-trial --inactive"), "network assignment")
    invoke("stop", expected=400)
    control("destroy")
    wait_for(lambda: current("shut off"), "isolated guest shutdown")
    invoke("stop")
    invoke("delete", expected=400)
    control("configure", hardware=dict(current(), link="default", extraNICs=[]))
    for mode in ("route", "nat"):
        invoke("edit", dict(base, mode=mode))
        network = invoke("start")["vmNetwork"]
        require(network["mode"] == mode and network["start"] == base["start"] and network["end"] == base["end"],
                "network mode/leases changed")
        invoke("stop")
    invoke("delete")
    require(len(g.api("host?op=vm-networks")["vmNets"]["items"]) == 1, "custom network not removed")
    print("OK isolated network, route, NAT, DHCP, multiple adapters, port and powered-off reference guards")

    # An extra software bridge exists in this private guest only. It has
    # no uplink and is never connected to the management interface.
    g.sudo("ip link add br-lab type bridge; ip link set dev br-lab up")
    require("br-lab" in g.api("host?op=vm-networks")["vmNets"]["bridges"], "bridge not discovered")
    control("configure", 400, hardware=dict(current(), link="bridge:absent"))
    control("configure", hardware=dict(current(), link="bridge:br-lab"))
    control("start")
    wait_for(lambda: current("running"), "bridged VM")
    require("bridge='br-lab'" in g.sudo("virsh dumpxml zslmnas-trial --inactive") and
            "vnet" in g.sudo("ip -o link show master br-lab"), "tap did not join expected bridge")
    control("destroy")
    wait_for(lambda: current("shut off"), "bridged VM stop")
    g.sudo("ip link set dev br-lab down")
    control("start", 400)
    control("configure", hardware=dict(current(), link="default"))
    g.sudo("ip link delete br-lab type bridge")
    print("OK existing host bridge, tap membership, missing or disabled bridge guards")

    g.passt_route()
    require(state["passt"], "install signed Debian passt for this suite")
    rules = [dict(address="127.0.0.1", protocol="tcp", listen=18082, guest=80),
             dict(address="127.0.0.1", protocol="udp", listen=18083, guest=53)]
    cfg = dict(current(), link="passt", forwards=rules)
    for unsafe in (dict(rules[0], listen=443), dict(rules[0], address="192.0.2.74"), rules[1]):
        control("configure", 400, hardware=dict(cfg, forwards=[unsafe, rules[1]]))
    control("configure", hardware=cfg)
    control("start")
    wait_for(lambda: current("running"), "user-mode network guest")
    listeners = g.sudo("ss -Hlnut")
    require(all("127.0.0.1:"+str(p["listen"]) in listeners for p in rules), "passthrough ports not bound")
    control("destroy")
    wait_for(lambda: current("shut off"), "user-mode guest shutdown")
    control("configure", hardware=dict(current(), link="default", forwards=[]))
    listeners = g.sudo("ss -Hlnut")
    require(not any("127.0.0.1:"+str(p["listen"]) in listeners for p in rules), "passthrough port survived shutdown")
    print("PASS  libvirt passt TCP and UDP port bindings, port guards and release")
