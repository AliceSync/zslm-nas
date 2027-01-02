"""Personal scopes and production storage workers in a disposable guest."""
import copy
import secrets


def test(g, require, wait_for):
    def policy(action, **fields):
        return g.api("policy", dict(action=action, revision=g.api("policy")["revision"], **fields))

    member = copy.copy(g)
    member.user, member.password = "labreader", secrets.token_urlsafe(20)
    created = policy("addUser", name=member.user, role="member", newPassword=member.password)
    home = next(u["home"] for u in created["users"] if u["name"] == member.user)
    admin = next(u["home"] for u in created["users"] if u["name"] == g.user)
    require(home == "/scratch/user/labreader" and admin == "/scratch/user/"+g.user, "unexpected default home")
    data = home+"/src"
    for path in (data, data+"/skip", data+"/denied"):
        g.api("files", dict(action="mkdir", path=path))
    for name in ("one", "two", "skip/private", "denied/protected"):
        g.api("files?path="+data+"/"+name, b"same", (200, 201, 204))
    for name in ("allowed", "hidden"):
        g.api("files?path="+admin+"/"+name, b"own", (200, 201, 204))
    policy("rule", rule=dict(subject="user:"+member.user, path=data+"/denied", deny=1))
    policy("rule", rule=dict(subject="user:"+member.user, path=data+"/skip/private", deny=2))
    policy("rule", rule=dict(subject="user:"+g.user, path=admin+"/hidden", deny=2))

    def login():
        member.child = g.child
        member.cookie = member.csrf = ""
        info = member.api("login", dict(user=member.user, password=member.password))
        require(info["role"] == "member", "expected a limited account")
        member.csrf = info["csrf"]

    login()
    g.api("access?user=plugin:index&path=/scratch", expected=404)
    g.api("application-directories?user="+member.user+"&path="+home, expected=404)

    def status(who, tool):
        return next(row for row in who.api("plugins") if row["id"] == tool)

    def submit(who, tool, action, expected=200, **fields):
        return who.api("plugins", dict(id=tool, action=action, token=status(who, tool)["token"], **fields), expected)

    def ready(who, tool, previous=None):
        state = status(who, tool)
        require(not state.get("error"), tool+": "+state.get("error", ""))
        scan = state.get("last", {}).get("scan")
        return scan if scan != previous else None

    submit(member, "dedup", "run", 400, user=g.user)
    submit(g, "index", "run", 400, grant=dict(source=home))
    tools = ("index", "dedup", "verify")
    submit(member, "index", "run", 400)
    g.host("app-storage", name="scratch", action="tools", token=g.inventory()["appStorage"]["token"])
    g.api("host?op=report-storage", expected=403)
    old = {}
    for tool in tools:
        require(status(member, tool)["home"] == home and status(g, tool)["home"] == admin, "wrong scope")
        token = status(member, tool)["token"]
        submit(member, tool, "run")
        submit(g, tool, "run")
        member.api("plugins", dict(id=tool, action="stop", token=token), 400)
        for who in (member, g):
            old[who.user, tool] = wait_for(lambda: ready(who, tool), "first "+tool+" report", 70)
            report = who.api("report?id="+tool)
            expected = {data+"/one", data+"/two"} if who is member else {admin+"/allowed"}
            require(report["count"] == len(expected) and {row["path"] for row in report["items"]} == expected,
                    "scanned an unreadable or foreign path")
            require(all(("sha256" in row) == (tool != "index") for row in report["items"]), "content authority")
            if tool == "dedup":
                require(report["alerts"] == (1 if who is member else 0), "wrong duplicate count")
        require(old[member.user, tool] != old[g.user, tool], "shared report IDs")
    require([v["path"] for v in member.api("files?path="+home)["items"]] == [data], "wrote files to home")
    g.host("app-storage", name="", action="tools", token=g.inventory()["appStorage"]["token"])
    for tool in tools:
        require(status(member, tool).get("reportPool") == "scratch", "report lost its original pool")
    require(any(b["pool"]=="scratch" and "存储工具" in b["id"]
                for b in g.inventory()["appStorage"]["bindings"]), "missing report pool summary")
    submit(member, "index", "schedule", interval=60)
    g.sudo(r"""
test "$(find /srv/zslm-nas/scratch/system/tools -type f -name '*.json' | wc -l)" = 6
test -z "$(find /var/lib/zslm-nas/reports -type f -name '*.json' -print -quit)"
test "$(stat -c %U:%a /srv/zslm-nas/scratch/system/tools)" = zslm-nas:700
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

    print("OK personal scopes, distinct worker identities, private namespaces and confined roots")
    g.cold_boot()
    login()
    for tool in tools:
        for who in (member, g):
            require(wait_for(lambda: ready(who, tool), "restored "+tool+" report") == old[who.user, tool],
                    "lost personal report after boot")
    require(status(member, "index")["interval"] == 60 and not status(g, "index")["interval"], "shared schedule")
    g.sudo("systemctl is-active --quiet zslm-nas-plugin@index.service")
    g.api("files?path="+data+"/new", b"new", (200, 201, 204))
    submit(member, "verify", "run")
    wait_for(lambda: ready(member, "verify", old[member.user, "verify"]), "new integrity scan")
    report = member.api("report?id=verify")
    require(report["alerts"] == 1 and report.get("comparedTo"), "lost integrity reference")
    g.api("plugins", dict(id="verify", action="accept", scan=report["scan"]), 400)
    deny = dict(subject="user:"+member.user, path=data, deny=1)
    policy("rule", rule=deny)
    for tool in tools:
        require(not status(member, tool).get("last"), "stale report disclosed")
        member.api("report?id="+tool, expected=404)
        require(ready(g, tool) == old[g.user, tool], "revoked a different user")
    member.api("plugins", dict(id="verify", action="accept", scan=report["scan"]), 400)
    submit(member, "verify", "run")
    wait_for(lambda: ready(member, "verify"), "empty scan")
    hidden = member.api("report?id=verify")
    require(not hidden.get("items") and not hidden["alerts"], "hidden file disclosed as missing")
    policy("removeRule", rule=deny)
    require(not status(member, "verify").get("last"), "old report restored")
    submit(member, "verify", "run")
    wait_for(lambda: ready(member, "verify"), "re-granted scan")
    report = member.api("report?id=verify")
    require(report["alerts"] == 1, "revocation reset the reference")
    member.api("plugins", dict(id="verify", action="accept", scan=report["scan"]))
    for tool in tools:
        submit(member, tool, "clear", confirm="CLEAR")
        require(not status(member, tool).get("last") and not status(member, tool)["interval"], "failed clear")
        require(ready(g, tool) == old[g.user, tool], "cleared another account")
    g.sudo("""test "$(find /srv/zslm-nas/scratch/system/tools -name '*.json' | wc -l)" = 3""")
    policy("updateUser", name=member.user, role="member", disabled=True)
    member.api("plugins", expected=401)
    print("PASS  personal storage tools, real workers, cold boot, schedules, ACL and account isolation")
