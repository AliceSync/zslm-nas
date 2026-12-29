"""Identity lifecycle in smoke-storage.py --accounts' disposable guest."""
import base64
import copy
import hmac
import secrets
import subprocess
import time


def test(owner, tmp, require):
    staff = copy.copy(owner)
    staff.user = "labstaff"
    staff.password = secrets.token_urlsafe(12)
    staff.cookie = staff.csrf = ""
    staff.ssh = list(owner.ssh)
    key = tmp/"staff"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    staff.public_key = key.with_suffix(".pub").read_text().strip()
    staff.ssh[staff.ssh.index("-i")+1] = key
    staff.ssh[-1] = "gna-labstaff@127.0.0.1"
    console = dict(kind="ssh", cols=92, rows=29)

    def change(action="updateUser", expected=200, **changes):
        revision = owner.api("policy")["revision"]
        return owner.api("policy", dict(action=action, name=staff.user, revision=revision, **changes), expected)

    def member():
        staff.cookie = staff.csrf = ""
        state = staff.api("login", dict(user=staff.user, password=staff.password))
        staff.csrf = state["csrf"]
        require(state["role"] == "member" and not state.get("ssh"), "wrong member role")
        staff.api("overview")
        for url in ["system", "policy", "host?op=inventory", "release", "remote", "entrance"]:
            staff.api(url, expected=403)
        staff.api("console", console, 403)

    def enroll():
        # Enrollment and recovery use this temporary member only. No key,
        # QR path, code or session identifier is printed or written to disk.
        challenge = staff.api("account", dict(action="prepareMFA"))
        require(challenge["label"] == staff.user+"@"+owner.pin[:8].upper() and
                challenge.get("qr", "").startswith("M4 4h7v1h-7z"), "incorrect enrollment label or symbol")
        token = base64.b32decode(challenge["secret"])
        mac = hmac.digest(token, (int(time.time())//30).to_bytes(8, "big"), "sha1")
        offset = mac[-1] & 15
        code = (int.from_bytes(mac[offset:offset+4], "big") & 0x7fffffff) % 1000000
        enabled = staff.api("account", dict(action="enableMFA", otp=f"{code:06d}"))
        recovery = enabled["recovery"]
        require(enabled["session"]["mfa"] and len(set(recovery)) == 8, "incomplete TOTP activation")
        staff.csrf = enabled["session"]["csrf"]
        staff.api("logout", {})
        staff.cookie = staff.csrf = ""
        login = dict(user=staff.user, password=staff.password)
        prompt = staff.api("login", login)
        require(prompt.get("needOTP") and not prompt.get("csrf"), "TOTP prompt not enforced")
        staff.api("overview", expected=401)
        session = staff.api("login", dict(login, otp=recovery[0]))
        staff.csrf = session["csrf"]
        require(session["role"] == "member" and session["mfa"], "recovery changed role")
        replay = copy.copy(staff)
        replay.cookie = replay.csrf = ""
        replay.api("login", dict(login, otp=recovery[0]), expected=401)
        reset = staff.api("account", dict(action="disableMFA", otp=recovery[1]))
        require(not reset["session"].get("mfa"), "TOTP remained enabled")
        staff.csrf = reset["session"]["csrf"]
        print("OK certificate-specific TOTP label, setup, password-only challenge and one-time recovery")

    def promote():
        change(role="admin")
        staff.api("overview", expected=401)
        staff.login()
        staff.ssh_password(staff.password)
        staff.api("system", dict(action="public-key", publicKey=staff.public_key))
        require(staff.sudo('test "$SUDO_USER" = gna-labstaff; id -u').strip() == "0", "sudo mapping")

    def revoked():
        staff.api("overview", expected=401)
        owner.sudo(r"""
u=gna-labstaff
test "$(getent passwd "$u" | cut -d: -f7)" = /usr/sbin/nologin
test "$(passwd -S "$u" | cut -d' ' -f2)" = L
case " $(id -Gn "$u") " in *" zslm-nas-admin "*) exit 1;; esac
test ! -e "/etc/zslm-nas/keys/$u"
test ! -e "/run/zslm-nas-agent/console/$u"
slice="user-$(id -u "$u").slice"
for i in $(seq 1 30); do
    case $(systemctl show -p ActiveState --value "$slice") in
        inactive|failed) exit 0;;
    esac
    sleep 1
done
exit 1
""")

    change("addUser", role="member", newPassword=staff.password)
    member()
    enroll()
    owner.sudo("if getent passwd gna-labstaff; then exit 1; fi")
    print("OK ordinary user has no OS account, system management or terminal access")
    promote()
    change(expected=400, role="member", groups=["missing"])
    require(staff.api("system?view=identity")["activated"], "invalid policy changed OS account")
    require(staff.api("console", console)["id"], "Web SSH was not opened")
    owner.sudo(r"""
u=gna-labstaff
test "$(id -u "$u")" != "$(id -u "$SUDO_USER")"
test "$(stat -c %a "/home/$u")" = 700
test -s "/etc/zslm-nas/keys/$u"
test -s "/run/zslm-nas-agent/console/$u"
test "$(getent passwd "$u" | cut -d: -f7)" = /bin/bash
for i in $(seq 1 15); do
    if ps -u "$u" -o comm= | grep -qx bash; then exit 0; fi
    sleep 1
done
exit 1
""")
    print("OK own Linux identity, password, sudo, separate public key and active non-root Web SSH")
    change(role="member")
    revoked()
    member()
    print("OK demotion removed OS grants, both keys, web session and active login slice")
    promote()
    staff.password = secrets.token_urlsafe(12)
    change("resetPassword", newPassword=staff.password)
    revoked()
    staff.login()
    staff.ssh_password(staff.password)
    owner.sudo("test ! -e /etc/zslm-nas/keys/gna-labstaff")
    change(role="admin", disabled=True)
    revoked()
    require(owner.api("system?view=identity")["activated"], "primary identity disturbed")
    print("OK admin password reset, reactivation with no old key, suspension and owner continuity")
