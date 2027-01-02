"""Run signed updates through the normal Web API on an isolated guest.

Only the guest's manual unit gets a temporary drop-in to substitute signed
loopback transport during this suite. Neither the vendor sources nor the
maintainer binary on disk are modified. All persistent test writes land in
the disposable QEMU overlay.
"""
import re

GUARD = 'test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01; test -f /etc/zslm-nas/appliance; '
UNIT = "zslm-nas-maintain@manual.service"
INSTALL = """set -eu
systemctl stop zslm-nas-maintain.timer
d=/run/zslm-nas-apt-lab
mkdir -m700 "$d"
mkdir -m700 /root/zslm-nas-apt-lab
install -m700 aptlab /root/zslm-nas-apt-lab/worker
echo "DIGEST  /root/zslm-nas-apt-lab/worker" | sha256sum --strict -c -
unit=/run/systemd/system/zslm-nas-maintain@manual.service.d
mkdir -m755 "$unit"
cat >"$unit/lab.conf" <<'UNIT'
[Service]
Environment=ZSLMNAS_GUEST_APT=disposable ZSLMNAS_APT_SUITE=web
ExecStart=
ExecStart=/root/zslm-nas-apt-lab/worker -test.run ^TestSignedGuestPackage$ -test.v -test.timeout=155m
UNIT
systemctl daemon-reload
"""
REMOVE = """set -eu
unit=/run/systemd/system/zslm-nas-maintain@manual.service.d
unlink "$unit/lab.conf"
rmdir "$unit"
unlink /root/zslm-nas-apt-lab/worker
rmdir /root/zslm-nas-apt-lab
rmdir /run/zslm-nas-apt-lab
systemctl daemon-reload
systemctl start zslm-nas-maintain.timer
"""


def test(g, digest, zfs, require, wait_for):
    output = g.ui_dir
    captured = set()

    def show(mode):
        if output is None or mode in captured:
            return
        g.browser_view(mode, job=seen[-1])
        captured.add(mode)

    state = g.api("system")
    require(not state.get("trialId") and not state["settings"]["proxy"] and state["trustedSources"],
            "web maintenance needs a fresh unconfigured guest")
    require(re.fullmatch("[0-9a-f]{64}", digest), "invalid guest worker checksum")
    g.sudo(GUARD+INSTALL.replace("DIGEST", digest))
    print("OK guest manual service provisioned for signed loopback transport", flush=True)
    original = state["settings"]

    def network(settings):
        trial = g.api("system", dict(action="network", settings=settings))
        g.api("system", dict(action="network-keep", trialId=trial["trialId"]))

    network(dict(original, proxy="http://127.0.0.1:18091"))
    print("OK committed proxy from the Web API", flush=True)
    expected = {"linux-headers-amd64", "zfsutils-linux", "zfs-dkms"} if zfs else {"make"}
    selection = dict(names=sorted(expected), upgrade=False)
    seen = []
    live = set()

    def begin(kind, **kwargs):
        job = g.api("system", dict(action=kind, **kwargs))["report"]
        require(job["kind"] == kind and job["id"] not in seen and not job.get("plan"),
                "queue did not issue a fresh job")
        print("OK Web queued", kind, flush=True)
        seen.append(job["id"])
        return job["id"]

    def progress():
        report = g.api("system?view=progress")
        require(report.get("id") == seen[-1], "progress belongs to a different job")
        if report.get("percent") is not None:
            require(0 <= report["percent"] <= 100, "invalid package percentage")
        if report.get("total"):
            require(0 <= report["bytes"] <= report["total"], "bad archive count")
        if report["status"] == "running":
            key = (report.get("phase"), report.get("worker"))
            if key not in live:
                live.add(key)
                print("OK Web activity", *key, "packages", report.get("packages", 0),
                      "percent", report.get("percent"), "CPU ms", report.get("cpuMillis"), flush=True)
            if zfs and key[0] == "install" and key[1] in ("dkms", "build"):
                show("compile")
        return report

    def check_unit():
        result = g.sudo("systemctl show -p ActiveState,Result,ExecMainStatus "+UNIT)
        if "ActiveState=failed" in result:
            diag = g.sudo("journalctl --no-pager -o cat -b -u "+UNIT+
                          " -n 12 | grep -E 'debian_guest_test.go|^--- FAIL|Failed at step|Failed to execute' || true")
            raise SystemExit("manual unit failure "+result+diag[:450])

    def finish(status="ok"):
        def done():
            report = progress()
            if report["status"] == "queued":
                check_unit()
            if report["status"] in ("running", "queued"):
                return None
            route = "本机 · 不联网" if report.get("operation") == "remove" else "系统代理"
            require(report["status"] == status and report.get("finished") and report.get("route") == route,
                    "unexpected task outcome "+report["status"]+" "+report.get("message", ""))
            return report

        end = wait_for(done, "Web result", 9300 if zfs else 240)
        def inactive():
            check_unit()
            return g.sudo("systemctl show -p ActiveState --value "+UNIT).strip() == "inactive"

        wait_for(inactive, "manual unit exit", 35)
        return end

    def plan():
        begin("package-plan", selection=selection)
        preview = finish()["plan"]
        changes = {p["name"].split(":")[0]: p["to"] for p in preview["changes"]}
        require(expected <= changes.keys() and not preview.get("owner"), "invalid preview or leaked session proof")
        print("OK Web plan", len(changes), "changes", flush=True)
        return preview["id"], changes

    if not zfs:
        # Demonstrate an actual worker startup failure, before any APT
        # command runs. The queue must unlock, archive the error and allow
        # the next legitimate job without changing the vendor unit.
        fault = "/run/systemd/system/"+UNIT+".d/test-failure.conf"
        g.sudo(GUARD+"printf '[Service]\\nExecStart=\\nExecStart=/usr/bin/false\\n' >"+
               fault+"; systemctl daemon-reload")
        begin("check")

        def interrupted():
            r = progress()
            return r if r["status"] == "error" else None

        failed = wait_for(interrupted, "early manual service failure", 40)
        require(failed.get("finished") and any("ExecMainStatus=1" in s for s in failed.get("details", [])),
                "missing systemd failure evidence")
        g.sudo(GUARD+"unlink "+fault+"; systemctl daemon-reload")
        print("OK queued job failure detected and archived with systemd status", flush=True)

    plan_id, changes = plan()
    first = g.cookie, g.csrf
    g.login()
    require(not g.api("system?view=progress").get("plan"), "plan disclosed to second session")
    g.api("system", dict(action="package-apply", planId=plan_id), (400, 403, 409))
    g.cookie, g.csrf = first
    if not zfs:
        g.sudo(GUARD+"touch /run/zslm-nas-apt-lab/stall")
        job = begin("package-apply", planId=plan_id)
        wait_for(lambda: progress().get("phase") == "download" and
                 g.sudo("if test -f /run/zslm-nas-apt-lab/blocked; then echo yes; fi").strip(),
                 "real blocked archive request")
        g.api("system", dict(action="stop-maintenance", jobId=seen[0], confirm="STOP"), (400, 403, 409))
        require(not progress().get("stopping"), "expired ticket canceled another job")
        if output is not None:
            show("stop")
        else:
            g.api("system", dict(action="stop-maintenance", jobId=job, confirm="STOP"))
        stopped = finish("stopped")
        require(not stopped["changed"] and stopped["total"] > 0, "canceled transfer was installed")
        g.sudo(GUARD+"cd /run/zslm-nas-apt-lab; unlink stall; unlink blocked; "
               "if dpkg-query -W -f='${db:Status-Status}' make 2>/dev/null | grep -qx installed; then exit 1; fi")
        print("OK Web stop during real download, stale ticket rejected", flush=True)
        plan_id, retry = plan()
        require(changes == retry, "plan changed after cancellation")
    begin("package-apply", planId=plan_id)
    installed = finish()
    require(installed["changed"] == len(changes) and installed["bytes"] == installed["total"] > 0 and
            len(installed["details"]) >= 3 and not installed.get("plan"), "incomplete final Web report")
    print("OK Web install", installed["changed"], "packages", installed["bytes"], "bytes", flush=True)
    if zfs:
        require(any(p == "install" and worker in ("dkms", "build") for p, worker in live) and
                installed.get("cpuMillis", 0) > 1000, "no visible DKMS activity or CPU time")
    begin("package-plan", selection=selection)
    current = finish()
    require(not current.get("plan") and "无需安装" in current["message"], "repeated install plan failed")
    before = g.api("system?view=packages")
    tracked = {name.split(":")[0]: r for name, r in before.get("managed", {}).items()}
    require(all(tracked.get(name, {}).get("origin") == "direct" and
                not tracked[name].get("pending") for name in expected), "missing direct install metadata")
    if not zfs:
        old = {p["name"]: p["version"] for p in before["items"] if p.get("version")}
        begin("package-plan", selection=dict(names=["make"], remove=True))
        preview = finish()["plan"]
        require(preview["changes"] == [dict(name="make", **{"from": changes["make"]}, to="")],
                "unexpected removal preview")
        begin("package-apply", planId=preview["id"])
        removed = finish()
        require(removed.get("changed") == 1 and removed.get("operation") == "remove", "removal not applied")
        after = g.api("system?view=packages")
        old.pop("make")
        require(not after.get("managed", {}).get("make") and
                old == {p["name"]: p["version"] for p in after["items"] if p.get("version")},
                "unexpected changes to other packages")
        print("PASS  offline exact-name removal preserved every other installed package", flush=True)
        plan_id, retry = plan()
        require(changes == retry, "reinstallation version changed")
        begin("package-apply", planId=plan_id)
        require(finish()["changed"] == 1, "reinstallation failed")
    history = g.api("system?view=history")
    require([r.get("id") for r in history[:len(seen)]] == seen[::-1], "Web job history was lost")
    for r in history:
        require(not (r.get("plan") or r.get("bootId") or r.get("pending")) and
                all("127.0.0.1" not in s for s in r.get("details", [])), "private history data")
    inventory = {p["name"].split(":")[0]: p.get("version") for p in g.api("system?view=packages")["items"]}
    require(all(inventory.get(k) == v for k, v in changes.items()), "approved versions differ from dpkg")
    if output is not None:
        require(captured == ({"compile"} if zfs else {"stop"}), "missing browser maintenance evidence")
        # Check both views, including results that completed between polls.
        for scope in ("user", "system"):
            rows = g.api("logs?view="+scope)
            ids = {r.get("jobId") for r in rows if r.get("system", False) == (scope == "system")}
            require(set(seen) <= ids, "missing job identifiers in "+scope+" log")
    network(original)
    g.sudo(GUARD+REMOVE)
    print("PASS  Web proxy, signed APT, systemd job, session binding, versions, no-op and history", flush=True)
