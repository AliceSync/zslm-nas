"""Run only from smoke-storage's private lost-access-safe QEMU lab."""


def fallback(g, require):
    # Exclusively in the pinned machine. Occupy the first three HTTPS
    # choices on loopback so the published port must become 10443.
    g.sudo(r"""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
systemctl stop zslm-nas
cd /run/systemd/system
set -C
cat >zslm-lab-bind.socket <<'END'
[Socket]
ListenStream=127.0.0.1:443
ListenStream=127.0.0.1:8443
ListenStream=127.0.0.1:9443
END
printf '[Service]\nExecStart=/usr/bin/false\n' >zslm-lab-bind.service
systemctl daemon-reload
systemctl start zslm-lab-bind.socket
systemctl start zslm-nas
for n in $(seq 1 40); do
    if nft list table inet zslm_nas_input | grep -wq 10443; then exit 0; fi
    sleep 1
done
exit 1
""")
    for i in range(2):
        if i:
            g.sudo("systemctl restart zslm-nas-agent")
        g.cookie = g.csrf = ""
        g.csrf = g.api("login", dict(user=g.user, password=g.password), port=g.alt)["csrf"]
        active = g.api("host?op=firewall", port=g.alt)["firewall"]
        require(active["protected"] == [22, 80, 443, 10443] and active["active"], "fallback not protected")
        entrance = g.api("entrance", port=g.alt)
        require(entrance["port"] == 10443 and entrance["warning"], "missing actual fallback listener")
    g.sudo(r"""
systemctl stop zslm-lab-bind.socket
systemctl restart zslm-nas
for n in $(seq 1 40); do
    if test -s /run/zslm-nas-plugins/console.json && ! nft list table inet zslm_nas_input | grep -wq 10443; then exit 0; fi
    sleep 1
done
exit 1
""")
    g.login()
    require(g.api("host?op=firewall")["firewall"]["protected"] == [22, 80, 443], "stale fallback")
    print("PASS  real HTTPS fallback under a drop policy, agent restart and retired listener")


def firewall(g, require):
    before = g.api("host?op=firewall")["firewall"]
    require(before["available"] and not before["active"] and not before["enabled"], "unexpected firewall state")
    g.sudo('test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; nft add table inet untouched_lab')
    policy = dict(enabled=True, default="drop", rules=[
        dict(action="accept", protocol="tcp", source="192.0.2.0/28", port=4500, end=4504),
        dict(action="accept", protocol="udp", source="2001:db8::7", port=53),
        dict(action="drop", protocol="tcp", port=22),
        dict(action="drop", protocol="any", source="0.0.0.0/0"),
    ])
    g.host("firewall", 403, action="sync", slot=1443)
    g.host("firewall", 403, action="listener", listener=1443)
    g.host("firewall", 400, action="save", token=before["token"], firewall=dict(policy, default="other"))
    g.host("firewall", action="save", token=before["token"], firewall=policy)
    active = g.api("host?op=firewall")["firewall"]
    require(active["active"] and active["protected"] == [22, 80, 443] and not active.get("warning"), "inactive table")
    g.host("firewall", 400, action="save", token=before["token"], firewall=policy)
    g.host("firewall", action="keep", token=active["trial"]["id"])
    table = g.sudo("nft list table inet zslm_nas_input")
    require("policy drop" in table and "4500-4504" in table and "2001:db8::7" in table, "missing rules")
    def check_ports(ports):
        live = g.api("host?op=firewall")["firewall"]
        require(live["active"] and live["protected"] == ports, "unexpected protected listeners "+str(live["protected"]))
        nft = g.sudo("nft list table inet zslm_nas_input")
        require(("18080" in nft) == (18080 in ports), "stale HTTP listener in nftables")
        if 80 not in ports:
            require(not g.sudo("ss -Hln 'sport = :80'").strip(), "HTTP 80 was not retired")

    test = dict(action="try", port=443, httpPort=18080)
    token = g.api("entrance", test)["trialId"]
    check_ports([22, 80, 443, 18080])
    g.api("entrance", dict(action="cancel", trialId=token))
    check_ports([22, 80, 443])
    token = g.api("entrance", test)["trialId"]
    g.sudo("systemctl restart zslm-nas-agent; sleep 2")
    check_ports([22, 80, 443, 18080])
    g.api("entrance", dict(action="confirm", trialId=token))
    check_ports([22, 443, 18080])
    # The independent table is transient. Verify isolation on each boot.
    g.sudo("nft list table inet untouched_lab")
    g.cold_boot()
    g.sudo("nft add table inet untouched_lab")
    check_ports([22, 443, 18080])
    require(g.api("entrance")["httpPort"] == 18080, "HTTP setting did not survive reboot")
    redirect = g.sudo("""bash -ec 'exec 3<>/dev/tcp/127.0.0.1/18080; printf "GET /?secret HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3; head -c 1024 <&3'""")
    require("307" in redirect and "https://" in redirect and "secret" not in redirect, "unsafe custom HTTP redirect")
    token = g.api("entrance", dict(test, httpPort=80))["trialId"]
    g.api("entrance", dict(action="confirm", trialId=token))
    check_ports([22, 80, 443])
    print("PASS  HTTP-only port change, cancel, agent restart, reboot, redirect and rollback under default drop")
    g.verify_entrance()
    fallback(g, require)
    g.sudo("nft list table inet untouched_lab; nft delete table inet untouched_lab")
    g.cold_boot()
    active = g.api("host?op=firewall")["firewall"]
    require(active["active"] and active["enabled"], "firewall not restored")
    g.sudo("nft list table inet zslm_nas_input")
    stopped = g.host("firewall", action="save", token=active["token"], firewall=dict(policy, enabled=False))
    require(not stopped["firewall"]["active"], "firewall still active")
    g.host("firewall", action="keep", token=stopped["firewall"]["trial"]["id"])
    require("zslm_nas_input" not in g.sudo("nft list tables"), "managed table left behind")
    print("PASS  real nftables independent table, IPv4/6, default drop, mandatory SSH, HTTP/S and trial, reboot and disable")


def interfaces(g, require, wait_for):
    import time

    def current():
        return g.api("host?op=interfaces")["interfaces"]

    name = g.sudo("""ip -o -4 addr | awk '$4 == "10.0.2.15/24" {print $2;exit}'""").strip()
    require(name.startswith(("en", "eth")) and name.isalnum(), "unexpected test NIC "+repr(name))
    item = next(x for x in current()["items"] if x["name"] == name)
    if item.get("blocked"):
        print(g.sudo("grep -hE '^(NETWORK_FILE|ADMIN_STATE|IFNAME)=' /run/systemd/netif/links/*; readlink /sys/class/net/"+name+"/device/driver || true"))
        raise SystemExit(item["blocked"])
    require("10.0.2.15/24" in item["addresses"] and item.get("gateway", "") in ("", "10.0.2.2"), "QEMU network expected")

    # Reproduce the graphical installer's MAC-specific primary profile
    # with its exact embedded secondary networkd configuration.
    from pathlib import Path
    template = (Path(__file__).resolve().parents[2]/"cmd/installer/spare.network").read_text()
    require("\nEND\n" not in template and template.startswith("# Wired"), "spare network template")
    g.sudo("""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
cd /etc/systemd/network
sed -i 's/^Name=en.*/MACAddress=52:54:00:3a:00:01/' 20-zslm-nas.network
cat >30-zslm-nas-spare.network <<'END'
"""+template+"END\n")
    g.cold_boot()

    def spare():
        return next(x for x in current()["items"] if x["mac"] == "52:54:00:3a:00:02")

    second = spare()
    require(second.get("spare") and not second.get("blocked") and not second["up"], "spare NIC not safely idle")
    options = dict(name=second["name"], token=second["token"], action="try")
    g.host("interfaces", 400, **options, link=dict(mode="static", address="10.0.2.31/24"))
    res = g.host("interfaces", **options, link=dict(mode="static", address="10.71.0.15/24", ipv6=False))
    wait_for(lambda: current().get("trial", {}).get("ready") and "10.71.0.15/24" in (spare()["addresses"] or []),
             "second interface ready", 45)
    first = next(x for x in current()["items"] if x["name"] == name)
    g.host("interfaces", 400, name=name, action="try", token=first["token"], link=dict(mode="dhcp"))
    g.host("interfaces", name=second["name"], action="keep", token=res["interfaces"]["trial"]["id"])
    require("10.0.2.15/24" in first["addresses"], "management NIC changed")
    print("OK two independent NICs, no overlapping subnet or parallel trials")

    def configure():
        first = next(x for x in current()["items"] if x["name"] == name)
        param = dict(mode="static", address="10.0.2.15/24", gateway="10.0.2.2",
                     dns=["10.0.2.3"], metric=119, mtu=1500, ipv6=True)
        g.host("interfaces", 400, name=name, action="try", token=first["token"], link=dict(param, gateway="10.0.2.15"))
        result = g.host("interfaces", name=name, action="try", token=first["token"], link=param)
        trial = result["interfaces"]["trial"]
        time.sleep(6)
        wait_for(lambda: current().get("trial", {}).get("ready"), "applied configuration", 40)
        require("metric 119" in g.sudo("ip -4 route show default"), "trial gateway metric")
        return trial["id"]

    trial = configure()
    g.host("interfaces", 400, name=name, action="keep", token="wrong")
    g.host("interfaces", name=name, action="restore", token=trial)
    time.sleep(5)
    require("trial" not in current(), "rollback not completed")
    print("OK rollback after static trial with verified DHCP networking")
    configure()
    g.sudo("systemctl restart zslm-nas-agent; sleep 5")
    require("trial" not in current() and "metric 119" not in g.sudo("ip -4 route show default"),
            "agent restart retained unconfirmed trial")
    print("OK agent restart automatically reverted pending change")
    trial = configure()
    g.host("interfaces", name=name, action="keep", token=trial)
    time.sleep(5)
    g.cold_boot()
    item = next(x for x in current()["items"] if x["name"] == name)
    require(item["config"]["mode"] == "static" and "metric 119" in g.sudo("ip -4 route show default"),
            "confirmed static address not restored")
    g.host("interfaces", name=name, action="try", token=item["token"], link=dict(mode="dhcp", ipv6=True))
    time.sleep(126)
    require("trial" not in current() and "metric 119" in g.sudo("ip -4 route show default"),
            "time-based recovery left DHCP active")
    second = spare()
    require("10.71.0.15/24" in second["addresses"] and not second.get("gateway") and
            second["config"]["mode"] == "static", "second NIC lost after reboot or primary rollback")
    print("PASS  interface settings persisted across boot and automatic 120 second trial rollback")


def probe(g, media, require, wait_for):
    path = "/scratch/probe.iso"
    with media.open("rb") as src:
        g.api("files?path="+path, src)
    g.passt_route()
    forward = [dict(protocol=p, address="127.0.0.1", listen=18082+i, guest=8080+i)
               for i, p in enumerate(("tcp", "udp"))]
    g.host("app-storage", name="scratch", token=g.inventory()["appStorage"]["token"])
    spec = dict(name="linktest", cpus=1, memory=512, disks=[dict(size=4, format="qcow2")],
                allocation=g.inventory()["appStorage"]["token"],
                network=True, nic="virtio", link="passt", boot="cdrom", serial=True, forwards=forward)
    g.api("install", dict(vm=spec, path=path))
    v, = g.api("host?op=vms")["vms"]
    require(v["state"] == "running" and v["disks"][0]["pool"] == "scratch",
            "probe did not start on the global pool")
    print(g.sudo(r"""
serial=$(virsh ttyconsole zslmnas-linktest)
case "$serial" in /dev/pts/[0-9]*) timeout 19 cat "$serial" | tail -15;; esac
ss -nltup | grep passt
"""))

    def packets():
        data = g.sudo(r"""
timeout 5 bash -c 'exec 8<>/dev/tcp/127.0.0.1/18082;head -1 <&8' || :
timeout 5 bash -c 'exec 8<>/dev/udp/127.0.0.1/18083;echo zslm-udp >&8;head -1 <&8' || :
""")
        print("received", repr(data))
        return "zslm-tcp\n" in data and "zslm-udp\n" in data

    wait_for(packets, "mapped guest TCP and UDP responses", 52)
    g.host("vm", name=v["name"], action="destroy", token=v["uuid"], revision=v["revision"])
    wait_for(lambda: "passt" not in g.sudo("ss -nltup"), "mapping cleanup", 30)
    print("PASS  private guest DHCP, mapped TCP and UDP round trips, mapping removal")
