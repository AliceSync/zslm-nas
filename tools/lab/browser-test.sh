#!/bin/bash
# Local browser and QEMU under the same ordinary account. Use a dedicated
# driver, a disposable home and the Chromium sandbox. No public endpoints.
set -euo pipefail
[[ $EUID != 0 && $# -ge 1 ]] || { echo "usage: browser-test.sh --entry|--raid1|--vm|--rebuild|--autotask|--maintenance|--nested IMAGE SHA256 LAB [AUTOTASK_TAR_GZ | ISO_SHA256 | ISO ISO_SHA256 [--reference DIR] | --package-mirror ARCHIVE | --zfs-mirror ARCHIVE]" >&2; exit 1; }
umask 077
ulimit -c 0
bin=$(command -v node)
[[ $bin == /* && $("$bin" -p 'Number(process.versions.node.split(".")[0])>=22') == true ]] || { echo 'Node.js 22+ required' >&2; exit 1; }
here=$(dirname "$(realpath -- "$0")")
tmp=$(mktemp -d)
driver=
cleanup() {
    if [[ -n $driver ]]; then
        kill "$driver" 2>/dev/null || :
        wait "$driver" || :
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
export HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/config" XDG_CACHE_HOME="$tmp/cache"
mkdir -m700 "$HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
export DRIVER_PORT
DRIVER_PORT=$(python3 -I -c 'import socket
with socket.socket() as s:
    s.bind(("127.0.0.1",0))
    print(s.getsockname()[1])')
options=(--port="$DRIVER_PORT" --allowed-ips=127.0.0.1)
if [[ -n ${ZSLMNAS_BROWSER_PREFIX:-} ]]; then
    base=$(realpath -e -- "$ZSLMNAS_BROWSER_PREFIX")
    [[ $base =~ ^/[a-zA-Z0-9_./-]+$ && $(stat -c %a:%u "$base") == 700:"$EUID" ]] || { echo 'expected a private Debian tool directory' >&2; exit 1; }
    export BROWSER_BINARY="$base/usr/lib/chromium/chromium"
    if [[ -d "$base/usr/share/OVMF" && -z ${ZSLMNAS_OVMF_DIR:-} ]]; then
        export ZSLMNAS_OVMF_DIR="$base/usr/share/OVMF"
    fi
    lib="$base/usr/lib/x86_64-linux-gnu"
    export NAS_TEST_LIB="$lib:$lib/pulseaudio:$base/usr/lib/chromium"
    export NAS_TEST_ISO="$base/usr/bin/xorriso"
    mkdir "$tmp/bin"
    printf '%s\n' '#!/bin/sh' 'exec env LD_LIBRARY_PATH="$NAS_TEST_LIB" "$NAS_TEST_ISO" "$@"' > "$tmp/bin/xorriso"
    chmod 700 "$tmp/bin/xorriso"
    export PATH="$tmp/bin:$PATH"
    printf '<fontconfig><dir>%s/usr/share/fonts</dir><cachedir prefix="xdg">fontconfig</cachedir></fontconfig>\n' "$base" >"$tmp/fonts.conf"
    env LD_LIBRARY_PATH="$NAS_TEST_LIB" FONTCONFIG_FILE="$tmp/fonts.conf" \
        "$base/usr/lib/chromium/chromedriver" "${options[@]}" >"$tmp/driver.log" 2>&1 &
else
    export BROWSER_BINARY="${BROWSER_BINARY:-/usr/bin/chromium}"
    chromedriver "${options[@]}" >"$tmp/driver.log" 2>&1 &
fi
driver=$!
# Require our own process to remain alive after binding its loopback port.
python3 -I - "$DRIVER_PORT" "$driver" <<'PY'
import http.client, json, os, sys, time
for _ in range(50):
    time.sleep(.2)
    os.kill(int(sys.argv[2]),0)
    c = http.client.HTTPConnection("127.0.0.1",int(sys.argv[1]),timeout=1)
    try:
        c.request("GET","/status")
        res = c.getresponse()
        if res.status==200 and json.loads(res.read(65536))["value"]["ready"]:
            break
    except OSError:
        continue
    finally:
        c.close()
else:
    raise SystemExit("private ChromeDriver unavailable")
PY
kill -0 "$driver"
if [[ $1 == --rebuild ]]; then
    [[ $# == 4 || ( $# == 7 && $5 == --candidate-deb ) ]] || exit 1
    export ZSLMNAS_UI_LAB=1 ZSLMNAS_UI_SHOTS="$4"
    python3 -I -u "$here/smoke-storage.py" "$2" "$3" --rebuild "${@:5}"
elif [[ $1 == --autotask ]]; then
    [[ $# == 5 || ( $# == 8 && $6 == --candidate-deb ) ]] || exit 1
    export ZSLMNAS_UI_LAB=1 ZSLMNAS_UI_SHOTS="$4"
    python3 -I -u "$here/smoke-storage.py" "$2" "$3" --autotask "${@:5}"
elif [[ $1 == --nested ]]; then
    [[ $# == 6 || ( $# == 8 && $7 == --reference ) ||
       ( $# == 9 && $7 == --candidate-deb ) || ( $# == 11 && $7 == --reference && $9 == --candidate-deb ) ]] || exit 1
    export ZSLMNAS_UI_LAB=1 ZSLMNAS_UI_SHOTS="$4"
    python3 -I -u "$here/smoke-storage.py" "$2" "$3" --nested "${@:5}"
elif [[ $1 == --maintenance ]]; then
    [[ $# -ge 6 && ( $5 == --zfs-mirror || $5 == --package-mirror ) ]] || { echo 'supply a signed local package mirror' >&2; exit 1; }
    export ZSLMNAS_UI_LAB=1 ZSLMNAS_UI_SHOTS="$4"
    python3 -I -u "$here/smoke-storage.py" "$2" "$3" --web-maintenance "${@:5}"
else
    "$bin" "$here/smoke-host.mjs" "$@"
fi
