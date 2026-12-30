"""Personal scope and production worker isolation in a disposable guest."""
import copy
import json
import secrets


def test(g, require, wait_for):
    def policy(action, **fields):
        return g.api("policy", dict(action=action, revision=g.api("policy")["revision"], **fields))

    member = copy.copy(g)
    member.cookie = member.csrf = ""
    member.user, member.password = "labreader", secrets.token_urlsafe(20)
    created = policy("addUser", name=member.user, role="member", newPassword=member.password)
    home = next(u["home"] for u in created["users"] if u["name"] == member.user)
    require(home == "/local/labreader", "unexpected default home")
    data, reports = home+"/src", home+"/reports"
    for path in (data, reports, data+"/skip", data+"/denied"):
        g.api("files", dict(action="mkdir", path=path))
    for name in ("one", "two", "skip/private", "denied/protected"):
        g.api("files?path="+data+"/"+name, b"same", (200, 201, 204))
    policy("rule", rule=dict(subject="user:"+member.user, path=data+"/denied", deny=1))
    member.csrf = member.api("login", dict(user=member.user, password=member.password))["csrf"]
    picker = "application-directories?user="+member.user+"&path="
    for key in ("plugins", "report?id=dedup", picker+home):
        member.api(key, expected=403)
    require([item["path"] for item in g.api(picker+data)["items"]] == [data+"/skip"],
            "application picker exposed a file or private subtree")
    g.api(picker+"/local/"+g.user, expected=403)
    g.api("access?user=plugin:index&path=/local", expected=404)

    def status(tool):
        return next(row for row in g.api("plugins") if row["id"] == tool)

    def submit(tool, action, expected=200, **fields):
        return g.api("plugins", dict(id=tool, action=action, token=status(tool)["token"], **fields), expected)

    def ready(tool):
        state = status(tool)
        require(not state.get("error"), tool+": "+state.get("error", ""))
        return state.get("last", {}).get("scan")

    grant = dict(user=member.user, source=data, output=reports, enabled=True, exclude=[data+"/skip"])
    submit("dedup", "save", 400, grant=dict(grant, user=g.user))
    submit("verify", "save", 400, grant=dict(grant, output=data))
    tools = ("index", "dedup", "verify")
    old = {}
    for tool in tools:
        token = status(tool)["token"]
        submit(tool, "save", grant=grant)
        g.api("plugins", dict(id=tool, action="stop", token=token), 400)
        old[tool] = wait_for(lambda: ready(tool), "first "+tool+" report", 55)
        report = g.api("report?id="+tool)
        require(report["count"] == 2 and {row["path"] for row in report["items"]} == {data+"/one", data+"/two"},
                "read outside the authorized scope")
        require(all(("sha256" in row) == (tool != "index") for row in report["items"]), "content authority")
        if tool == "dedup":
            require(report["alerts"] == 1, "missing duplicate")
    output = member.api("files?path="+reports)["items"]
    require(len(output) == 3, "missing scoped output")
    for obj in output:
        body = member.api("content?path="+obj["path"], raw=True)
        require(json.loads(body)["count"] == 2 and b"/skip" not in body and b"/denied" not in body,
                "hidden input leaked in report")

    g.sudo(r"""
for tool in index dedup verify; do
    unit="zslm-nas-plugin@$tool.service"
    systemctl is-active --quiet "$unit"
    pid=$(systemctl show "$unit" -p MainPID --value)
    test "$pid" -gt 1
    test "$(stat -c %u "/proc/$pid")" = "$(id -u "gn-$tool")"
    test "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)"
    test ! -e "/proc/$pid/root/srv"
    test -S "/proc/$pid/root/broker/broker.sock"
    grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$pid/status"
done
""")
    print("OK distinct OS accounts, private network namespaces, confined roots and scoped reports")
    g.cold_boot()
    for tool in tools:
        require(wait_for(lambda: ready(tool), "restored "+tool+" report") == old[tool], "lost report after boot")
    g.api("files?path="+data+"/new", b"new", (200, 201, 204))
    submit("verify", "run")
    wait_for(lambda: ready("verify") != old["verify"], "new integrity scan")
    report = g.api("report?id=verify")
    require(report["alerts"] == 1 and report.get("comparedTo"), "lost integrity reference")
    deny = dict(subject="user:"+member.user, path=data, deny=1)
    policy("rule", rule=deny)
    for tool in tools:
        state = status(tool)
        require(not state["grant"]["enabled"] and not state.get("last"), "root revocation ignored")
        g.api("report?id="+tool, expected=404)
        submit(tool, "start", 400)
    g.api("plugins", dict(id="verify", action="accept", scan=report["scan"]), 400)
    g.sudo('for tool in index dedup verify; do ! systemctl is-active --quiet "zslm-nas-plugin@$tool.service" || exit 1; done')
    policy("removeRule", rule=deny)
    for tool in tools:
        require(not status(tool)["grant"]["enabled"], "grant reactivated silently")
    submit("verify", "start")
    wait_for(lambda: ready("verify"), "explicit restart")
    require(g.api("report?id=verify")["alerts"] == 1, "revocation reset the reference")
    policy("updateUser", name=member.user, role="member", disabled=True)
    require(not status("verify")["grant"]["enabled"], "account suspension ignored")
    for tool in tools:
        submit(tool, "remove")
        require(not status(tool)["installed"], "failed to revoke")
    print("PASS  application grants, real storage workers, cold boot, ACL and user revocation")
