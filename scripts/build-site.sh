#!/bin/bash
# Build a static site suitable for the root or a subdirectory.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022
export LC_ALL=C
out=${1:-dist/website}
repo=${2:-${GITHUB_REPOSITORY:-AliceSync/zslm-nas}}
[[ $# -le 2 && $repo =~ ^[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*$ ]] || { echo 'expected owner/repository' >&2; exit 1; }
[[ ! -e $out && ! -L $out ]] || { echo 'choose a new website directory' >&2; exit 1; }
v=$(./scripts/version.sh)
server_version=$(./cloud/scripts/version.sh)
go_version=$(awk '/^go /{print $2}' go.mod)
[[ $go_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir -p -- "$out/assets"
for name in index install cloud; do
    sed -e '/^@HEADER@$/r website/header.html' -e '/^@FOOTER@$/r website/footer.html' \
        -e '/^@HEADER@$/d' -e '/^@FOOTER@$/d' "website/$name.html" |
    sed -e "s|@REPO@|$repo|g" -e "s|@VERSION@|$v|g" -e "s|@GO@|$go_version|g" -e "s|@SERVER_VERSION@|$server_version|g" >"$out/$name.html"
done
install -m644 website/{site.js,releases.js,site.css} LICENSE "$out/"
install -m644 internal/web/static/{logo.svg,coast.png} \
    docs/images/{desktop,storage,health,app-data,pool-quotas,packages,replace-preview,transfers,routes,memory,updates,file-jobs,shop,docker,docker-storage,addon-catalog,install-confirm,night,shortcuts,storage-tools,tool-pages,directory-access,directory-pages,permission-pages,trash,web-ssh,addon-install,autotask,autotask-night,network,ups,firewall,install-member,protection,appearance,profile,notifications,system,progress,sharing,homes,events,hardware,linux-guest,install-disk,install-finish,install-wifi,install-network,console-login,first-run,cloud-server,cloud-portal,cloud-remote,cloud-network}.png "$out/assets/"
printf 'Site %s · https://github.com/%s/releases\n' "$out" "$repo"
