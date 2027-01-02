"""Exercise the 0.9.x file, app and container surfaces on a disposable NVMe guest."""

import hashlib
from pathlib import Path
import re
import secrets
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ASSETS = ("payload", "registry", "notes.gnapp", "catalog.json")
INSTALL = (HERE/"signed_main.sh").read_text() + r"""
apt_lab -y --no-install-recommends --no-remove install docker.io docker-cli skopeo
test -z "$(dpkg --audit)"
# The package's own trigger installs the boot policy. No manual enable.
systemctl is-enabled --quiet docker.service
systemctl start docker.service || :
test "$(systemctl show docker.socket -p RemoveOnStop --value)" = yes
for unit in docker.service docker.socket containerd.service; do
    if systemctl is-active --quiet "$unit"; then echo "unexpected service $unit before storage";exit 1;fi
done
test ! -e /run/docker.sock
test ! -e /run/zslm-nas-docker/ready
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

    check("pool", "member", "files")
    def placement(scope, pool):
        return guest.host("app-storage", name=pool, action=scope, token=guest.inventory()["appStorage"]["token"])

    def docker():
        return guest.api("host?op=docker")["docker"]

    def library(verb, pool, expected=200, token=None):
        status = guest.host("docker", expected, action="library-"+verb, name=pool,
                            confirm="RELEASE "+pool if verb == "release" else "",
                            token=token or docker()["storage"]["token"])
        if expected == 200:
            active = status["docker"]["storage"]
            require(active["ready"] == (verb == "on") and active["pool"] == (pool if verb == "on" else ""),
                    "unexpected library state")

    def check_mounts(pool):
        require(pool in ("lake", "stone"), "bad mount check")
        filesystem = "xfs" if pool == "stone" else "ext4"
        require(guest.sudo("findmnt --mountpoint /var/lib/docker -n -o FSTYPE").strip() == filesystem,
                "engine mounted on the wrong filesystem")
        guest.sudo("base=/srv/zslm-nas/"+pool+"/system/docker;"+r"""
set -- "$base"/*
test "$#" = 1
test "$1"/engine -ef /var/lib/docker
test "$1"/containerd -ef /var/lib/containerd
test "$1"/pull -ef /var/cache/zslm-nas-pull
test "$(docker info --format '{{.DockerRootDir}}:{{.Driver}}')" = "/var/lib/docker:overlay2"
test -d "$1"/engine/image
test ! -e /srv/zslm-nas/"""+pool+"/data/system/docker")

    def check_detached():
        guest.sudo(r"""
test ! -e /run/zslm-nas-docker/ready
test ! -e /run/docker.sock
for dir in /var/lib/docker /var/lib/containerd /var/cache/zslm-nas-pull; do
    if mountpoint -q "$dir"; then exit 1; fi
    test -z "$(ls -A "$dir")"
done
""")

    placement("", "stone")
    placement("app:pocket-notes", "lake")
    check("shop")
    guest.sudo('test -d /srv/zslm-nas/lake/system/apps/pocket-notes; test -z "$(ls -A /srv/zslm-nas/lake/system/apps/pocket-notes)"')
    placement("app:pocket-notes", "")
    print("PASS  GNAPP placement outside the shared tree, protected while retained and purged on request")
    guest.transfer_archive(archive, manifest)
    guest.sudo(INSTALL)
    guest.sudo(REGISTRY)
    guest.wait_web()
    before = docker()["storage"]
    require(not before["ready"] and before["target"] == "stone", "unexpected engine before activation")
    placement("docker", "lake")
    library("on", "stone", 400, before["token"])
    library("on", "lake")
    check_mounts("lake")
    require(docker()["storage"]["space"]["reserved"] == 1 << 30, "not reporting pool reserve")
    guest.host("unmount", 400, name="lake")
    guest.host("force-unmount-plan", 400, name="lake")
    print("PASS  Docker packaging stays inactive until three mounts are verified, active pool protected")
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
    guest.sudo('test -d /srv/zslm-nas/stone/system/apps/pocket-notes; test -z "$(ls -A /srv/zslm-nas/stone/system/apps/pocket-notes)"')
    print("PASS  online package inherited global XFS pool, protected when active and purged cleanly")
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
    original = [im["id"] for im in docker()["images"]]
    require(original, "no pulled fixture")
    library("release", "lake", 400)
    placement("docker", "")
    require(docker()["storage"]["pool"] == "lake", "live data moved without consent")
    library("off", "lake")
    check_detached()
    guest.host("delete-plan", 400, name="lake")
    library("on", "stone")
    check_mounts("stone")
    require(not docker().get("images"), "stored images leaked across pools")
    check("containers")
    library("release", "stone")
    check_detached()
    placement("docker", "lake")
    library("on", "lake")
    check_mounts("lake")
    require(original == [im["id"] for im in docker()["images"]], "original image lost")
    print("PASS  independent library, nonempty rejection, retention, release and safe reopen")
    guest.sudo("systemctl restart zslm-nas-agent")
    def connected():
        state = guest.api("host?op=inventory", expected=(200, 400, 503))
        return state.get("appStorage", {}).get("available")
    wait_for(connected, "agent reconnected", 60)
    check_mounts("lake")
    require(original == [im["id"] for im in docker()["images"]], "library changed after agent restart")
    print("PASS  ext4 and XFS engine, unchanged across agent restart")
    guest.sudo("docker create --name lab-other-service --pull=never --network=none "
               "10.194.89.2:5443/lab/payload:test >/dev/null")
    check("foreign", "docker-arm")
    bindings = guest.api("host?op=inventory&name=bindings")["appStorage"]["bindings"]
    require(any(v["id"].endswith("卷 boottest") and v["pool"] == "stone" and v["available"] for v in bindings),
            "missing cross-pool volume registration")
    # Boot without the ext4 engine disk but with a perfectly usable XFS
    # global pool. Both the OS partition and that fallback must stay empty.
    guest.cold_boot(missing=2)
    def offline():
        info = guest.inventory()
        if not info.get("appStorage", {}).get("available"):
            return False
        require(not any(v.get("mounted") and v["name"] == "lake" for v in info.get("volumes", [])),
                "absent engine pool is marked mounted")
        d = docker()
        if d["storage"].get("busy"):
            return False
        s = d["storage"]
        require(s["pool"] == s["target"] == "lake" and s.get("warning") and not s["ready"] and
                not d["running"] and not d.get("images"), "fallback or misleading Docker status on disk loss")
        return True
    wait_for(offline, "global pool back but Docker disk missing", 120)
    library("on", "lake", 400)
    guest.sudo(r"""
test -b /dev/vda
test ! -b /dev/vdb
test ! -e /srv/zslm-nas/lake/system
test -z "$(ls -A /srv/zslm-nas/stone/system/docker)"
for unit in docker.service docker.socket containerd.service; do
    if systemctl is-active --quiet "$unit"; then exit 1; fi
done
""")
    check_detached()
    print("PASS  missing Docker disk, no startup or write to the OS or global pool")
    guest.cold_boot()
    def restored():
        d = docker()
        if d["storage"].get("busy"):
            require(not d.get("token") and not d["storage"].get("token"),
                    "transition exposed a mutable snapshot")
            return False
        return any(c.get("name") == "bootcheck" and c.get("managed")
                   and c.get("state") == "running" for c in d.get("containers") or [])
    wait_for(restored, "container waiting for the engine and pool after boot", 150)
    library("off", "lake", 400)
    check_mounts("lake")
    guest.sudo('test -d /srv/zslm-nas/stone/system/docker-volumes')
    check("homes", "memory-remove", "docker-verify", "docker-clean")
    # The unmanaged container used a fixture with VOLUME /work. Retain
    # its anonymous volume across removal, then verify the storage guard.
    foreign = guest.sudo("docker container inspect --format '{{(index .Mounts 0).Name}}' lab-other-service").strip()
    require(re.fullmatch(r"[a-f0-9]{64}", foreign), "missing fixture-owned anonymous volume")
    guest.sudo("docker rm lab-other-service; docker image rm 10.194.89.2:5443/lab/payload:test")
    require(guest.sudo("docker volume ls -q").strip() == foreign, "unexpected engine volume")
    library("release", "lake", 400)
    guest.sudo("docker volume inspect "+foreign+" >/dev/null;docker volume rm "+foreign)
    print("PASS  preserved anonymous volume from unregistered container until explicit removal")
    library("release", "lake")
    check_detached()
    require(not docker()["storage"].get("libraries"), "detached library not released")
    print("PASS  two pools, file jobs, swap, signed app sources and private registry lifecycle")


def test_zfs_library(guest, wd, require):
    """Use only the singlez disposable guest and a static project-built binary."""
    require(guest.pool("singlez")["mounted"], "ZFS test pool not mounted")
    guest.sudo(INSTALL)
    subprocess.run(["bash", "-eu", "-c", """
. ./scripts/offline.sh
check_source
GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -buildvcs=false -o "$1" ./tools/lab/payload
""", "zfs-docker", wd/"payload"], cwd=ROOT, check=True, timeout=600)
    with (wd/"payload").open("rb") as src:
        digest = hashlib.file_digest(src, "sha256").hexdigest()
        src.seek(0)
        subprocess.run([*guest.ssh, "set -eC;umask 077;cat >vfs-check"], stdin=src, check=True, timeout=120)

    def change(action):
        current = guest.api("host?op=docker")["docker"]["storage"]
        return guest.host("docker", action="library-"+action, name="singlez", token=current["token"],
                          confirm="RELEASE singlez" if action == "release" else "")["docker"]["storage"]

    def select(pool):
        guest.host("app-storage", action="docker", name=pool, token=guest.inventory()["appStorage"]["token"])

    select("singlez")
    active = change("on")
    require(active["ready"] and active["driver"] == "vfs", "wrong ZFS driver")
    guest.sudo('echo "'+digest+'  vfs-check" | sha256sum --strict -c -;'+r"""
test "$(findmnt --mountpoint /var/lib/docker -n -o FSTYPE)" = zfs
test "$(docker info --format '{{.Driver}}')" = vfs
chmod 755 vfs-check
tar -cf - vfs-check | docker image import - nas-vfstest:lab
docker run --name vfs-run -d --pull=never --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges=true --user 1801:1801 -e TESTING=local \
    --tmpfs /work:rw,noexec,nosuid,nodev,mode=0777,size=1m nas-vfstest:lab /vfs-check verify
timeout 15 sh -ec 'until docker logs vfs-run | grep -qx "isolated uid=1801 persisted=0"; do sleep 1; done'
docker stop vfs-run
docker rm vfs-run
""")
    require(not change("off")["ready"], "still on the ZFS library")
    change("on")
    guest.sudo("docker image inspect nas-vfstest:lab >/dev/null; docker image rm nas-vfstest:lab")
    change("release")
    select("")
    print("PASS  ZFS-backed Docker vfs execution, retention, clean release and removal of dedicated placement")
