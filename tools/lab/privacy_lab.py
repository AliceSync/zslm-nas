"""Exercise three identities against the installed HTTPS service, including a cold boot."""
import copy
import secrets
from urllib.parse import quote


def test(g, require):
    group = "labfamily"
    root = "/scratch/共享资料"
    folder = root+"/相册"
    hidden = root+"/不继承"
    path = folder+"/海岸.txt"
    payload = secrets.token_bytes(321)

    def policy(action, **fields):
        revision = g.api("policy")["revision"]
        return g.api("policy", dict(action=action, revision=revision, **fields))

    def login(client):
        client.child = g.child
        client.cookie = client.csrf = ""
        auth = client.api("login", dict(user=client.user, password=client.password))
        require(auth["role"] == "member", "unexpected member role")
        client.csrf = auth["csrf"]

    def register(user, groups):
        client = copy.copy(g)
        client.user, client.password = user, secrets.token_urlsafe(24)
        policy("addUser", name=user, newPassword=client.password, role="member", groups=groups)
        login(client)
        return client

    def details(directory, user):
        return g.api("folder-access?path="+quote(directory)+"&user="+user)

    def draft(directory, rules, owner=""):
        old = details(directory, member.user)
        return dict(action="preview", path=directory, user=member.user, revision=old["revision"],
                    etag=old["etag"], policy=dict(owner=owner, isolated=True), rules=rules)

    def bin_ids(client, scope="personal"):
        page = client.api("trash?paged=1&view="+scope)
        return {v["id"] for v in page["items"] or []}

    policy("addGroup", name=group)
    owner = register("labowner", [])
    member = register("labmember", [group])
    for name in (root, folder, hidden):
        g.api("files?view=admin", dict(action="mkdir", path=name))
    get_file = "content?view=personal&path="+quote(path)
    put_file = "files?view=personal&path="+quote(path)
    member.api("folder-access?path="+quote(root), expected=403)
    rules = [dict(subject="group:"+group, allow=31), dict(subject="user:"+member.user, deny=8)]
    request = draft(root, rules, owner.user)
    check = g.api("folder-access", request)
    require(check["decision"]["effective"] == 23 and check["folder"]["owner"] == owner.user,
            "group union and individual denial differ from preview")
    member.api(put_file, payload, 403)
    request["action"] = "save"
    g.api("folder-access", request)
    g.api("folder-access", request, 409)
    g.api("folder-access", dict(draft(hidden, []), action="save"))
    require(details(folder, owner.user)["decision"]["effective"] == 31, "lost inherited ownership")
    stat = g.api("stat?view=admin&path="+quote(folder))
    require(stat["owner"] == owner.user, "manager did not see the assigned owner")
    for user, rights in ((owner, 31), (member, 23)):
        stat = user.api("stat?view=personal&path="+quote(folder))
        require("owner" not in stat and stat["rights"] == rights, "wrong personal file view")
        listing = user.api("files?view=personal&path="+quote(root))
        require([v["path"] for v in listing["items"]] == [folder], "isolated child visible")
    member.api(put_file, payload, (200, 201, 204))
    require(owner.api(get_file, raw=True) == payload, "owner could not read new file")
    deleted = member.api("files?view=personal", dict(action="trash", path=path))
    token = deleted["id"]
    restore = dict(action="restore", id=token)
    require(token in bin_ids(member) and token in bin_ids(g, "admin"), "missing recycle entry")
    for other in (g, owner):
        require(token not in bin_ids(other), "foreign recycle entry")
        other.api("files?view=personal", restore, 403)

    theme = dict(member.api("theme"), mode="dark", taskbar="#0f263f", titlebar="#315476", icons="line")
    member.api("theme", theme)
    pin = dict(app="files", path=folder)
    trash = dict(app="trash")
    saved = member.api("shortcuts")["token"]
    for area, op, item in (("desktop", "remove", trash), ("desktop", "add", pin), ("dock", "add", pin)):
        member.api("shortcuts", dict(token=member.api("shortcuts")["token"], place=area, action=op, item=item))
    member.api("shortcuts", dict(token=saved, place="desktop", action="reset"), 409)
    print("OK three accounts, inherited owner, group rules, private view, recycle bin and stale edits")

    g.cold_boot()
    login(owner)
    login(member)
    shortcuts = member.api("shortcuts")
    require(pin in shortcuts["desktop"] and pin in shortcuts["dock"] and trash not in shortcuts["desktop"],
            "layout lost across boot")
    require(member.api("theme") == theme, "appearance lost across boot")
    for other in (owner, g):
        pins = other.api("shortcuts")
        require(other.api("theme") != theme and trash in pins["desktop"] and
                pin not in pins["desktop"]+pins["dock"], "shared account settings")
    require(token in bin_ids(member) and token not in bin_ids(owner), "wrong bin after restart")
    require(details(folder, member.user)["decision"]["effective"] == 23, "lost folder policy")
    policy("updateUser", name=member.user, role="member", groups=[])
    member.api("shortcuts", expected=401)
    login(member)
    pins = member.api("shortcuts")
    require(pin not in pins["desktop"]+pins["dock"] and token not in bin_ids(member),
            "removed group still exposed revoked paths")
    member.api("files?view=personal", restore, 403)
    member.api("trash?view=admin", expected=403)
    g.api("files?view=admin", restore)
    member.api(get_file, expected=403)
    require(owner.api(get_file, raw=True) == payload, "admin restore changed data")
    require(token not in bin_ids(g, "admin"), "restored item still in trash")
    print("PASS  themes, shortcuts, ACL and private trash across boot, group removal and global restore")
