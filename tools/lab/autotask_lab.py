"""Verified official AutoTask input. All installation and writes stay in the guest."""
import contextlib
import copy
import json
import secrets

ARCHIVE_SHA = "c16314009165bb4ca21236f0860c454c31e2ace9ac4b0253c65f5e169cd35ef9"
VERSION = "2.2.0-rc.1"
BASE = "addons/autotask"
FRAME = BASE+"/frame?id="+"a"*32


def diagnose(g):
    with contextlib.suppress(Exception, SystemExit):
        print(g.sudo(r"""
systemctl show zslm-nas-autotask -p ActiveState -p Result -p ExecMainStatus
journalctl -q -b -u zslm-nas-autotask --no-pager -n 20 -o cat | grep -E '(^zslm-nas-autotask|[0-9]{2}:[0-9]{2}:[0-9]{2} |Failed to |Failed at |MountImages)' | grep -Ev '(login=|Bearer|Authorization|[A-Z2-7]{52})' || :
"""))


def verify_execution(g, task, call, require, wait_for):
    # Two private events with no external destination. Issue the manual
    # action once. Poll its record rather than reissuing a slow request.
    subscriber = call("POST", "tasks", dict(name="接收存档事件", enabled=False,
                      trigger=dict(type="event", event="log.ready", zone="Asia/Shanghai"),
                      action=dict(type="event", event=dict(name="lab.finished", data="{{event_data}}")),
                      policy=dict(timeout=30)), expected=201)["body"]
    call("POST", "tasks/"+subscriber["id"]+"/enabled", dict(revision=subscriber["revision"], enabled=True))
    sender = "tasks/"+task["id"]
    preview = call("POST", sender+"/preview", dict(revision=task["revision"]))["body"]
    require([s["taskId"] for s in preview["subscribers"]] == [subscriber["id"]], "wrong event preview")
    started = call("POST", sender+"/run", dict(revision=task["revision"], review=preview["review"]),
                   expected=202)["body"]["id"]

    def finished():
        child = [r for r in call("GET", "state")["body"]["runs"] if r.get("parentId") == started]
        if not child or not child[0].get("ended"):
            return False
        require(len(child) == 1 and child[0]["status"] == "success" and
                child[0]["taskId"] == subscriber["id"] and child[0]["eventName"] == "log.ready",
                "event was not delivered exactly once")
        return child[0]["id"]

    child = wait_for(finished, "local AutoTask event delivery", 40)
    require(call("GET", "runs/"+started)["body"]["status"] == "success", "sender failed")
    key = "NAS_LAB_ONLY"
    value = secrets.token_urlsafe(32)
    call("PUT", "secrets/"+key, dict(value=value))
    state = call("GET", "state")["body"]
    require(key in state["secrets"] and value not in json.dumps(state), "unexpected secret state")
    call("DELETE", "secrets/"+key, {})
    require(key not in (call("GET", "state")["body"].get("secrets") or []), "secret still listed")
    logs = g.sudo("journalctl -q -b -u zslm-nas -u zslm-nas-autotask --no-pager -n 200")
    require(value not in logs, "test secret in service journal")
    print("OK reviewed manual run, single subscriber delivery and private credential handling", flush=True)
    return child


def test(g, archive, require, wait_for):
    raw = archive.read_bytes()
    before = g.api(BASE)
    require(any(r["version"] == VERSION and r["sha256"] == ARCHIVE_SHA
                for r in before["releases"]), "no reviewed release")
    initial = before["status"]
    require(not any(initial[k] for k in ("running", "installed", "enabled", "data")), "already installed")
    member = copy.copy(g)
    member.user, member.password = "labmember", secrets.token_urlsafe(24)
    g.api("policy", dict(action="addUser", name=member.user, role="member", newPassword=member.password,
                         revision=g.api("policy")["revision"]))
    member.cookie = member.csrf = ""
    member.csrf = member.api("login", dict(user=member.user, password=member.password))["csrf"]
    member.api(BASE, expected=403)
    member.api(BASE, dict(action="install", version=VERSION, token=initial["token"]), 403)
    g.api("host", dict(request=dict(op="autotask", action="start", token=initial["token"])), 403)
    g.api(BASE, dict(action="install", version="latest", token=initial["token"]), 400)
    def state():
        return g.api(BASE)["status"]

    def install():
        saved = g.api(BASE, raw, addon=(VERSION, state()["token"]))["status"]
        require(saved["version"] == VERSION and saved["installed"] and saved["enabled"] and saved["running"],
                "install failed")

    def control(op):
        return g.api(BASE, dict(action=op, token=state()["token"], accept=True))["status"]

    def call(method, path, data=None, tag="", expected=200):
        reply = g.api(BASE+"/request", dict(method=method, path="/api/"+path,
                      body=json.dumps(data) if data is not None else "", etag=tag))
        require(reply["status"] == expected, "unexpected upstream status "+str(reply["status"])+" for "+path)
        return reply

    current = g.inventory()["appStorage"]
    require(not current.get("pool") and not current["available"] and state().get("storageError"),
            "unexpected initial data disk")
    denied = g.api(BASE, raw, 400, addon=(VERSION, state()["token"]))
    require("存储池" in denied.get("error", ""), "missing storage guidance on offline upload")
    g.host("app-storage", action="addon:autotask", name="scratch", token=current["token"])
    g.host("app-storage", 400, name="scratch", token=current["token"])
    require(state().get("pool") == "scratch", "selected pool not reflected in status")
    g.api(BASE, raw[:-1]+bytes([raw[-1] ^ 1]), 400, addon=(VERSION, state()["token"]))
    require(not state()["data"], "tamper created filesystem")
    print("OK release catalog, missing pool refusal, tamper, invalid versions, non-admin and generic API rejection")
    if g.ui_dir:
        g.browser_view("autotask", archive=str(archive.absolute()), version=VERSION)
    else:
        install()
    require(state()["running"] and state().get("pool") == "scratch", "not running on selected pool")
    current = g.inventory()["appStorage"]
    require(any(b["id"] == "AutoTask" and b["pool"] == "scratch" for b in current["bindings"]), "missing binding")
    g.host("app-storage", action="addon:autotask", name="", token=current["token"])
    g.host("unmount", 400, name="scratch")
    member.api(BASE+"/request", dict(method="GET", path="/api/state"), 403)
    member.api(FRAME, expected=403)
    g.api(BASE, dict(action="uninstall", token=initial["token"]), 400)
    for url in ("/api/permissions/exec", "/api/permissions/private", "/api/login",
                "/api/../login", "http://127.0.0.1/api/state", "/api/tasks/%2f"):
        g.api(BASE+"/request", dict(method="PUT", path=url, body="{}"), 400)
    page = g.api(FRAME, raw=True)
    require(b"importmap" in page and b"#login=" not in page and b"sessionStorage" not in page, "unsafe frame")
    g.sudo(r"""
unit=zslm-nas-autotask.service
systemctl is-active --quiet "$unit"
systemctl is-enabled --quiet "$unit"
pid=$(systemctl show "$unit" -p MainPID --value)
test "$pid" -gt 1
uid=$(id -u zslm-nas-autotask)
test "$uid" != "$(id -u zslm-nas)"
test "$(stat -c %u /proc/$pid)" = "$uid"
test "$(readlink /proc/$pid/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
root="/proc/$pid/root"
test ! -e "$root/srv"
test ! -e "$root/var/lib/zslm-nas"
test ! -e "$root/run/zslm-nas-agent"
test ! -e "$root/etc/shadow"
test "$(wc -l < "$root/etc/passwd")" = 2
test -S /run/zslm-nas-autotask/api.sock
test "$(stat -c %u "$root/state/private")" = "$uid"
test -f "$root/state/private/vault.key"
file=$(readlink -e /run/zslm-nas-agent/autotask.ext4)
test "$(dirname "$file")" = /srv/zslm-nas/scratch/system/addons/autotask
test "$(stat -c %s:%a:%u "$file")" = "1073741824:600:0"
test ! -e /var/lib/zslm-nas-agent/autotask/private.ext4
test "$(stat -c %a:%u /var/lib/zslm-nas-agent/autotask/autotask)" = "555:0"
grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$pid/status"
test "$(readlink /proc/$pid/ns/net)" != "$(readlink /proc/1/ns/net)"
test -S "$root/broker/out.sock"
child=$(cat "/proc/$pid/task/$pid/children" /proc/$pid/task/*/children | tr ' ' '\n' | sort -u | sed '/^$/d')
test "$(readlink /proc/$child/exe)" != ""
test "$(stat -c %u /proc/$child)" = "$uid"
grep -q '^CapEff:[[:space:]]*0000000000000000$' "/proc/$child/status"
grep -q '^CapAmb:[[:space:]]*0000000000000000$' "/proc/$child/status"
grep -Eq ' /state rw,nosuid,nodev,noexec.* - ext4 ' "/proc/$pid/mountinfo"
messages=$(journalctl -q -b -u "$unit" --no-pager)
test -n "$messages"
if printf '%s' "$messages" | grep -Eq '(#login=|Bearer |[A-Z2-7]{52})'; then exit 1; fi
""")
    first = call("GET", "state")
    require(first["body"]["version"] == VERSION and not any(first["body"]["capabilities"][k]
            for k in ("private", "exec", "utls")) and first["body"]["capabilities"]["localProxy"],
            "expected only isolated local proxy support")
    call("GET", "state", tag=first["etag"], expected=304)
    task = call("POST", "tasks", dict(name="每日存档提醒", enabled=False,
                trigger=dict(type="daily", clock="21:00", zone="Asia/Shanghai"),
                action=dict(type="event", event=dict(name="log.ready", data="{{date}}")),
                policy=dict(timeout=60)), expected=201)["body"]
    task_id = task["id"]
    view = call("GET", "tasks/"+task_id+"/export")["body"]
    require(not view["task"]["enabled"] and view["task"]["name"] == "每日存档提醒", "task export")
    if g.ui_dir:
        g.browser_view("autotask", version=VERSION)
    print("OK jailed process, mount, admin IPC, state/ETag, task save/export and redacted journal", flush=True)
    child_id = verify_execution(g, task, call, require, wait_for)
    g.cold_boot()
    wait_for(lambda: state()["running"], "component after cold boot", 65)
    call("GET", "tasks/"+task_id)
    require(call("GET", "runs/"+child_id)["body"]["status"] == "success", "lost run history across boot")
    stopped = control("stop")
    require(stopped["installed"] and not stopped["running"] and stopped["enabled"], "stop changed autostart")
    require(not control("disable")["enabled"], "could not disable autostart")
    require(control("snapshot").get("checkpoint") == VERSION, "missing rollback point")

    def check_backup(online):
        rows = g.api("host?op=inventory&name=bindings")["appStorage"]["bindings"]
        require(any(b["id"] == "AutoTask · 还原点" and b["pool"] == "scratch"
                    and b["available"] is online for b in rows), "wrong checkpoint location or state")

    check_backup(True)
    g.host("unmount", name="scratch")
    require(state().get("storageError"), "offline data pool ignored")
    check_backup(False)
    g.host("delete-plan", 400, name="scratch")
    g.host("mount", name="scratch")
    require(control("rollback")["version"] == VERSION, "rollback")
    check_backup(True)
    g.api(BASE+"/request", dict(method="GET", path="/api/state"), 503)
    g.api(FRAME, expected=503)
    require(control("start")["running"], "failed to restart")
    removed = control("uninstall")
    require(not removed["installed"] and not removed["enabled"] and removed["data"], "data not retained")
    install()
    call("GET", "tasks/"+task_id)
    print("OK cold boot, stop, start, remove, reinstall and retained task", flush=True)
    control("stop")
    # Replace only this throwaway guest's stopped, checked add-on executable.
    g.sudo("printf x >> /var/lib/zslm-nas-agent/autotask/autotask")
    damaged = state()
    require(not damaged.get("version") and damaged.get("warning"), "modified executable accepted")
    g.api(BASE, dict(action="start", token=damaged["token"]), 400)
    install()
    call("GET", "tasks/"+task_id)
    control("uninstall")
    require(g.api("session")["role"] == "admin", "NAS stopped with add-on")
    print("OK corrupt program refused, repaired without losing data, NAS available")
    require(not control("purge")["data"], "data left after purge")
    g.sudo('test -z "$(ls -A /srv/zslm-nas/scratch/system/addons/autotask)"')
    require(not state().get("pool") and state().get("storageError"), "unexpected fallback after purge")
    g.host("app-storage", name="scratch", token=g.inventory()["appStorage"]["token"])
    install()
    g.sudo('test "$(dirname "$(readlink -e /run/zslm-nas-agent/autotask.ext4)")" = /srv/zslm-nas/scratch/system/addons/autotask')
    require(control("uninstall")["data"], "lost inherited data disk")
    control("purge")
    print("PASS  AutoTask override, pinning, atomic checkpoint, purge and new install on global pool")
