"""Only invoked inside smoke-storage's freshly verified, private QEMU guest."""
import contextlib
import http.client
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


def test(guest, vm, require, wait_for, first_boot):
    monitor = Path(__file__).with_name("monitor.py")
    shot = os.getenv("ZSLMNAS_CONSOLE_SHOT")
    label = ""
    def expect_console(live=True, tty=1):
        def matches(body):
            return (body.count("ZSLM NAS") == 1 and body.count("HTTPS certificate SHA-256") == 1 and label in body and
                    "#######" in body and "https://10.0.2." in body and
                    guest.pin.upper() in body and ("Last known" in body) != live and "First setup" not in body)

        def shown():
            # agetty must repaint an already open, idle console. A matching
            # issue file alone does not mean the person at the machine sees it.
            if not matches(guest.sudo("cat /run/issue.d/50-zslm-nas.issue")):
                return False
            return matches(guest.sudo(f"LC_ALL=C tr -cd '[:print:]' </dev/vcs{tty}"))

        wait_for(shown, f"verified TTY{tty} address, fingerprint and status", 55)

    require(guest.sudo('printf "%s" "$SUDO_USER"') == guest.user, "Web and SSH usernames differ")
    guest.sudo("systemctl is-active --quiet zslm-nas-display; test -r /dev/vcs1")
    expect_console()
    if shot:
        subprocess.run([sys.executable, "-I", monitor, vm, "shot", "console.png"], check=True)
        with (vm/"console.png").open("rb") as src, Path(shot).open("xb") as out:
            shutil.copyfileobj(src, out)
    label = "Lab-Storage 07"
    require(guest.api("device", {"name": label})["name"] == label, "device name not saved")
    expect_console()
    print("OK live TTY1 updated its device label")
    def second_vt():
        guest.sudo("""systemctl start getty@tty2.service
for instance in tty1 tty2; do
    cmd=$(systemctl show -p ExecStart --value "getty@$instance.service")
    case "$cmd" in *--noclear*) exit 1 ;; esac
done""")
        expect_console(tty=2)

    second_vt()
    guest.sudo("systemctl stop zslm-nas.service zslm-nas-agent.service; systemctl restart zslm-nas-display")
    expect_console(False)
    expect_console(False, tty=2)
    print("OK idle TTY1, TTY2, last known HTTPS address and fingerprint without Web or agent")

    # Recreate the reported incident without modifying the VM clock or
    # invalidating the OS trust store. Preserve the original private key.
    before = guest.sudo("sha256sum /var/lib/zslm-nas/key.pem")
    guest.sudo("""cd /var/lib/zslm-nas
runuser -u zslm-nas -- openssl x509 -in cert.pem -signkey key.pem -sha256 \\
    -not_before "$(date -u -d '+8 hours' '+%Y%m%d%H%M%SZ')" -days 730 -out future.pem
mv -T future.pem cert.pem
systemctl start zslm-nas-agent zslm-nas""")
    previous = guest.pin
    new = first_boot(guest.child, vm, guest.port)
    checked = guest.sudo("openssl x509 -in /var/lib/zslm-nas/cert.pem -noout -fingerprint -sha256")
    require(new != previous and checked.split("=")[-1].strip().lower().replace(":", "") == new, "new TLS pin")
    require(before == guest.sudo("sha256sum /var/lib/zslm-nas/key.pem"), "replaced private key")
    guest.pin = new
    guest.login()
    tls = guest.api("entrance")["certificate"]
    require(tls.get("warning") and tls["fingerprint"] == new.upper(), "missing repair notice")
    expect_console()
    expect_console(tty=2)
    print("OK eight hour boot clock rollback, verified key reuse, new TLS fingerprint and warning")

    ticket = secrets.token_hex(24)
    older = guest.sudo("cat /proc/sys/kernel/random/boot_id")
    guest.api("reboot-status", expected=404, watch=ticket)
    with contextlib.suppress(OSError, http.client.HTTPException):
        guest.api("power", dict(action="reboot", confirm="REBOOT", watch=ticket))
    def rebooted():
        with contextlib.suppress(OSError, http.client.HTTPException):
            return guest.api("reboot-status", watch=ticket, expected=(200, 404)).get("rebooted") is True
        return False
    wait_for(rebooted, "fresh kernel and Web service after HTTP reboot", 240)
    require(guest.sudo("cat /proc/sys/kernel/random/boot_id") != older, "false reboot detected")
    guest.api("reboot-status", expected=404, watch=secrets.token_hex(24))
    guest.login()
    expect_console()
    second_vt()
    print("OK confirmed system reboot, post-reboot TTY, login and fresh SSH")

    guest.sudo("test ! -f /usr/lib/systemd/system/zslm-nas-fetch.service; test ! -f /usr/bin/gnapp")
    for path in ("store", "downloads", "app-data"):
        guest.api(path, expected=404)
    guest.api("apps", dict(action="open"), expected=404)
    print("OK archived services are absent, management is online")

    # Corrupt only the disposable guest. Keep its identity and primary key
    # untouched, and authenticate the new leaf via the pinned SSH channel
    # before sending another credential to the HTTPS server.
    guest.sudo("""systemctl stop zslm-nas
cd /var/lib/zslm-nas
test -d notifications
runuser -u zslm-nas -- sh -ec '
    umask 077
    for f in cert.pem queue.json app-jobs.json notifications/history.json; do
        printf broken >"$f"
    done'
systemctl start zslm-nas""")
    pin = first_boot(guest.child, vm, guest.port)
    checked = guest.sudo("openssl x509 -in /var/lib/zslm-nas/cert.pem -noout -fingerprint -sha256")
    require(pin != guest.pin and checked.split("=")[-1].strip().lower().replace(":", "") == pin,
            "unexpected TLS repair fingerprint")
    require(before == guest.sudo("sha256sum /var/lib/zslm-nas/key.pem"), "loss of usable private key")
    guest.pin = pin
    guest.login()
    status = guest.api("overview", raw=True).decode()
    for warning in ("通知历史已转为临时记录",):
        require(warning in status, "missing outage warning "+warning)
    guest.api("downloads", expected=404)
    guest.api("files?path=/local")
    guest.api("notifications")
    guest.sudo("""cd /var/lib/zslm-nas
for f in queue.json app-jobs.json notifications/history.json; do
    test "$(cat "$f")" = broken
done
systemctl is-active --quiet zslm-nas.service""")
    expect_console()
    expect_console(tty=2)
    print("OK damaged certificate, preserved key, isolated queues, intact login, files, notices and TTY")
