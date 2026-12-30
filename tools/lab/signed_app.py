"""Development fixture retained for the experimental GNApp code. No entry point in the core system."""

import copy
import hashlib
import re
import secrets
import subprocess


def expect(ok, explanation):
    if not ok:
        raise SystemExit(explanation)


def build(root, tmp):
    build_app = """. ./scripts/offline.sh
check_source
export GOOS=linux GOARCH=amd64 GOAMD64=v1
go build -trimpath -ldflags='-s -w -buildid=' -o "$1/gnapp" ./cmd/gnapp
go build -trimpath -ldflags='-s -w -buildid=' -o "$1/wordcount" ./examples/wordcount
"""
    subprocess.run(["bash", "-eu", "-c", build_app, "app-lab", tmp], cwd=root, check=True, timeout=600)

    def tool(*args):
        out = subprocess.run([tmp/"gnapp", *args], check=True, cwd=tmp,
                             capture_output=True, text=True, timeout=60)
        return out.stdout
    match = re.fullmatch(r"Ed25519 (\S+)\nSHA-256 ([a-f0-9]{64})\n", tool("keygen", "-out", "lab.key"))
    expect(match, "key generation failed")
    key, fp = match.groups()
    tool("pack", "-key", "lab.key", "-manifest", root/"examples/wordcount/app.json",
         "-program", "wordcount", "-out", "wordcount.gnapp")
    (tmp/"lab.key").unlink()
    payload = (tmp/"wordcount.gnapp").read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    tool("verify", "-fingerprint", fp, "-sha256", digest, "wordcount.gnapp")
    return payload, digest, key, fp


def test(guest, kit):
    payload, digest, key, fp = kit
    api = guest.api
    pkg = "/local/wordcount.gnapp"
    api("files?path="+pkg, payload)
    api("store", dict(action="inspect", path=pkg, digest="0"*64), 400)
    inspect = api("store", dict(action="inspect", path=pkg, digest=digest))
    expect(inspect["fingerprint"] == fp and inspect["digest"] == digest and
           inspect["package"]["key"] == key and inspect["package"]["id"] == "wordcount", "bundle mismatch")
    install = dict(action="import", path=pkg, digest=digest)
    api("store", install, 400)  # Correct signature, untrusted publisher.
    api("store", dict(action="trust", key=key, confirm="TRUST "+"0"*64), 400)

    def publisher(op):
        api("store", dict(action=op, key=key, confirm=op.upper()+" "+fp))

    publisher("trust")
    api("store", install)
    app = dict(id="wordcount", digest=digest)

    def manage(op, **fields):
        return api("store", dict(action=op, **app, **fields, revision=api("store")["revision"]))

    def call(op, status=200, who=guest, **fields):
        return who.api("apps", dict(action=op, **app, **fields), status)

    def notice(page):
        expect("config" not in page and "saveConfig" not in page, "raw configuration disclosed")
        return next(a["label"] for a in page["actions"] if a["action"] == "notice")

    manage("install", grant={"private": "none"})
    manage("start")
    expect(notice(call("open")) == "开启导出通知", "unexpected initial state")
    expect(notice(call("notice")) == "关闭导出通知", "preference not applied")
    manage("stop")
    manage("start")
    expect(notice(call("open")) == "关闭导出通知", "preference lost after restart")
    print("OK local bundle signature, publisher trust, installation and app configuration across restart")
    # No path selector or app-provided unit name. This fresh guest only runs this app.
    guest.sudo(r'''
root=/var/lib/zslm-nas-agent/apps
set -- "$root"/programs/wordcount/*
test "$#" = 1
test -f "$1" && test ! -L "$1"
test "$(stat -c %u:%a "$1")" = 0:555
set -- "$root"/config/wordcount/*
test "$#" = 1
test "$(stat -c %u:%a "$1")" = 0:600
test ! -d "$root"/data/wordcount
set -- "$root"/work/*/service
test "$#" = 1
test "$1" -ef "$root"/programs/wordcount/*
id=$(basename "$(dirname "$1")")
unit="zslm-nas-app@$id.service"
systemctl is-active --quiet "$unit"
test "$(systemctl show -p RootDirectory --value "$unit")" = "$root/work/$id"
for property in DynamicUser PrivateNetwork PrivateDevices NoNewPrivileges; do
    test "$(systemctl show -p "$property" --value "$unit")" = yes
done
test "$(systemctl show -p ProtectSystem --value "$unit")" = strict
test "$(systemctl show -p CapabilityBoundingSet --value "$unit")" = ""
''')
    print("OK system disk, private work root, dynamic user, private devices and network, no capabilities")

    user, password = "appreader", secrets.token_hex(16)
    api("policy", dict(action="addUser", name=user, role="member", newPassword=password,
                       revision=api("policy")["revision"]))
    member = copy.copy(guest)
    member.cookie = member.csrf = ""
    member.csrf = member.api("login", dict(user=user, password=password))["csrf"]
    member.api("store", dict(action="stop", **app), 403)
    call("open", 403, member)
    source, output = "/local/allowed", "/local/result"
    text, report = source+"/text.txt", output+"/report.txt"
    for name in (source, output):
        api("files", dict(action="mkdir", path=name))
    api("files?path="+text, "你好\nZSLM X\n".encode())
    call("count", 403, selected=text)
    grant = dict(source=source, output=output, users=[user], private="none")
    manage("grant", grant=grant)
    call("count", 403, selected=text)
    grant["read"] = True
    manage("grant", grant=grant)
    expect(notice(call("open", who=member)) == "开启导出通知", "cross-user configuration leak")
    call("count", (403, 404), member, selected=text)
    call("count", 403, selected=pkg)
    call("export", 400, selected=text, output="/local/wrong.txt")
    page = call("export", selected=text, output=report)
    result = api("content?path="+report, raw=True)
    expect("字符 10 · 行数 2 · 空白分词 3" in page["summary"] and
           result == (page["summary"]+"\n").encode(), "incorrect exported report")
    call("export", 409, selected=text, output=report)
    expect(any(n["title"] == "应用任务已完成" and "wordcount" in n["detail"]
               for n in api("overview").get("inbox", [])), "completion callback missing")
    expect(not any("wordcount" in n["detail"] for n in member.api("overview").get("inbox", [])),
           "another user received a private notification")
    print("OK user isolation, input, read, output and ACL checks, write-once export and personal callback")
    publisher("suspend")
    call("open", 400)
    publisher("restore")
    call("open", 400)
    manage("uninstall", confirm="REMOVE wordcount")
    publisher("untrust")
    api("store", install, 400)
    guest.sudo('test ! -e /var/lib/zslm-nas-agent/apps/programs/wordcount/'+digest)
    print("PASS  publisher suspension, no automatic restart, uninstall and trust revocation")
