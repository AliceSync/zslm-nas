"""Exercise the 0.9.x file, app and container surfaces on a disposable NVMe guest."""

import hashlib
from pathlib import Path
import secrets
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ASSETS = ("payload", "registry", "notes.gnapp", "catalog.json")
INSTALL = (HERE/"signed_main.sh").read_text() + r"""
apt_lab -y --no-install-recommends --no-remove install docker.io docker-cli skopeo
test -z "$(dpkg --audit)"
systemctl enable --now docker.service
docker info >/dev/null
"""

# A veth pair with no route out of the server namespace. Only our local Go
# payload and public sample catalog are supplied. All keys are short-lived.
REGISTRY = r"""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
test -f /etc/zslm-nas/appliance
trap 'rc=$?; if [ "$rc" -ne 0 ]; then journalctl -b --no-pager -n 16 -u zn-lab-registry >&2; fi' EXIT
ip netns add zn-registry
ip link add zn-host type veth peer name zn-store netns zn-registry
ip addr add 10.194.89.1/30 dev zn-host
ip link set zn-host up
ip -n zn-registry addr add 10.194.89.2/30 dev zn-store
ip -n zn-registry link set zn-store up
ip -n zn-registry link set lo up
dir=/run/zn-lab-registry
useradd -r -M -U -s /usr/sbin/nologin -d "$dir" zn-registry
install -d -m 700 -o zn-registry -g zn-registry "$dir"
# /run may be mounted noexec. Only the statically built local fixture
# goes under /usr/local, root-owned and not writable by the service.
install -Dm555 registry /usr/local/lib/zn-lab/registry
install -m 444 payload notes.gnapp catalog.json "$dir"
cd "$dir"
systemd-run --quiet --unit=zn-lab-registry -p User=zn-registry -p Group=zn-registry \
    -p NoNewPrivileges=yes -p ProtectHome=yes -p PrivateTmp=yes \
    -p NetworkNamespacePath=/run/netns/zn-registry -p WorkingDirectory="$dir" \
    /usr/local/lib/zn-lab/registry
for i in $(seq 1 20); do
    test ! -s lab.crt || break
    sleep 1
done
test -s lab.crt
test ! -L lab.crt
systemctl is-active zn-lab-registry
install -m 644 lab.crt /usr/local/share/ca-certificates/zn-lab.crt
update-ca-certificates
systemctl restart zslm-nas-agent zslm-nas
"""


def prepare(wd, guest):
    # Compile with the same pinned toolchain as the release. The sample
    # signing keys live in the lab scratch directory and never enter the VM.
    subprocess.run([ROOT/"scripts/example-store.sh", wd/"example"], cwd=ROOT, check=True, timeout=600)
    subprocess.run(["bash", "-eu", "-c", r"""
. ./scripts/offline.sh
check_source
export GOOS=linux GOARCH=amd64 GOAMD64=v1
for cmd in guestcheck registry payload; do
    go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$1/$cmd" "./tools/lab/$cmd"
done
""", "components", wd], cwd=ROOT, check=True, timeout=600)
    for file in ("publisher.pub", "catalog.pub"):
        shutil.copyfile(wd/"example"/file, wd/file)
    public = wd/"example/public"
    shutil.copyfile(public/"catalog.json", wd/"catalog.json")
    shutil.copyfile(public/"pocket-notes/0.9.0.gnapp", wd/"notes.gnapp")
    for name in ASSETS:
        with (wd/name).open("rb") as src:
            digest = hashlib.file_digest(src, "sha256").hexdigest()
            src.seek(0)
            command = (f"set -eC; umask 077; cat >{name}; "
                       f"echo '{digest}  {name}' | sha256sum -c -")
            subprocess.run([*guest.ssh, command], stdin=src, check=True, timeout=120)


def test(guest, wd, archive, manifest, require, wait_for):
    require(not guest.inventory().get("volumes") and not guest.api("homes").get("homes"),
            "expected an empty appliance")
    prepare(wd, guest)
    # Use a second administrator so that setup, Web-only provisioning and
    # first-login OS account creation are all exercised on the same device.
    password = secrets.token_urlsafe(24)
    guest.api("policy", dict(action="addUser", role="admin", name="labadmin",
                             newPassword=password, revision=guest.api("policy")["revision"]))
    with (wd/"guest.password").open("x", encoding="ascii") as f:
        f.write(password+"\n")

    def check(*cases):
        for case in cases:
            subprocess.run([wd/"guestcheck", "-port", str(guest.port), "-pin", guest.pin,
                            "-case", case], cwd=wd, check=True, timeout=360)

    check("pool", "member", "files", "shop")
    guest.transfer_archive(archive, manifest)
    guest.sudo(INSTALL)
    guest.sudo(REGISTRY)
    guest.wait_web()
    # The same isolated TLS server hosts the catalog and the Docker fixture.
    # Verify the actual source address of each new request at the destination.
    initial = guest.api("system")["settings"]
    profile = initial.get("network") or {}
    require(not initial.get("proxy") and not profile.get("routes"), "unexpected network policy")
    proxy = "http://10.194.89.2:5444"

    def network(settings):
        trial = guest.api("system", dict(action="network", settings=settings))
        guest.api("system", dict(action="network-keep", trialId=trial["trialId"]))

    def observed():
        return guest.sudo("journalctl -b --no-pager -o cat -u zn-lab-registry").splitlines()

    def routed(case, path, route):
        before = len(observed())
        check(case)

        def confirmed():
            seen = [line for line in observed()[before:] if line.endswith(" "+path)]
            require(all(line == route+" "+path for line in seen), "unexpected path for "+case)
            return seen

        wait_for(confirmed, "fixture request via "+route, 12)

    manifest_path = "/v2/lab/payload/manifests/test"
    network(dict(initial, proxy=proxy, network=dict(profile, routes={"docker": {"mode": "direct"}})))
    routed("online-shop", "/catalog.json", "lab-proxy")
    check("cancel-budget", "memory")
    routed("containers", manifest_path, "lab-direct")
    network(dict(initial, proxy=proxy))
    routed("pull", manifest_path, "lab-proxy")
    network(dict(initial, network=dict(profile, routes={"docker": {"mode": "custom", "proxy": proxy}})))
    routed("pull", manifest_path, "lab-proxy")
    # A known closed port on the same namespace. Neither the still functional
    # global route nor a direct connection may be used as a fallback.
    offline = {"mode": "custom", "proxy": "http://10.194.89.2:5445"}
    network(dict(initial, proxy=proxy, network=dict(profile, routes={"docker": offline})))
    before = len(observed())
    check("pull-unavailable")
    require(not any(line.endswith(" "+manifest_path) for line in observed()[before:]),
            "failed proxy caused a fallback to a working route")
    network(initial)
    print("PASS  proxied catalog, Docker direct, inherited and independent routes, no fallback")
    guest.sudo("docker create --name lab-other-service --pull=never --network=none "
               "10.194.89.2:5443/lab/payload:test >/dev/null")
    check("foreign", "docker-arm")
    guest.cold_boot()
    wait_for(lambda: any(c.get("name") == "bootcheck" and c.get("managed")
                         and c.get("state") == "running"
                         for c in guest.api("host?op=docker")["docker"].get("containers", [])),
             "container waiting for the engine and pool after boot", 150)
    check("homes", "memory-remove", "docker-verify", "docker-clean")
    print("PASS  two pools, file jobs, swap, signed app sources and private registry lifecycle")
