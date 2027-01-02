#!/bin/bash
# Repack the maintained source tree without .git, local secrets, lab disks
# or generated binaries. Also works inside our exported source tarball.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C TZ=UTC
umask 022
out=${1:-dist}
version=$(./scripts/version.sh)
name=zslm-nas-$version-source
if [[ $out != --build-info ]]; then
    mkdir -p "$out"
    out=$(realpath -e -- "$out")
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# List all allowed source locations, including dotfiles required by forks.
{
    printf '%s\0' .gitignore go.mod README.md LICENSE CONTRIBUTING.md SECURITY.md
    for f in cmd/installer/spare.network .github/workflows/{release,cloud-release}.yml installer/start installer/initramfs/zslmnas \
        packaging/{control,preinst,postinst,prerm,postrm,GO-LICENSE}; do
        printf '%s\0' "$f"
    done
    find cmd internal gnapp examples -type f \( -name '*.go' -o -name app.json -o -name '*.js' -o -name '*.html' \
        -o -name '*.css' -o -name '*.svg' -o -name '*.png' \) -print0
    find cloud -type f \( -name '*.go' -o -name '*.js' -o -name '*.html' -o -name '*.css' \
        -o -name '*.md' -o -name '*.sh' -o -name '*.service' \) -print0
    find tools/lab -type f -name '*.go' -print0
    find docs -type f \( -name '*.md' -o -name '*.png' \) -print0
    find packaging -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.slice' -o -name 'tty1.conf' -o -name 'sftp.conf' -o -name 'libvirt-guests.conf' \) -print0
    find scripts tests tools installer -type f \( -name '*.md' -o -name '*.sh' -o -name '*.py' -o -name '*.mjs' -o -name '*.cfg' \) -print0
    find website -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' -o -name '*.svg' -o -name '*.md' \) -print0
} >"$tmp/input"
sort -zu "$tmp/input" >"$tmp/files"
while IFS= read -r -d '' src; do
    [[ -f $src && ! -L $src ]] || { echo "missing source $src" >&2; exit 1; }
done <"$tmp/files"
if [[ -d .git || -f .git ]]; then
    git ls-files -z | sort -zu >"$tmp/index"
    comm -z -23 "$tmp/index" "$tmp/files" >"$tmp/missing"
    if [[ -s $tmp/missing ]]; then
        echo 'Tracked files missing from source selection. Review scripts/source.sh.' >&2
        tr '\0' '\n' <"$tmp/missing" >&2
        exit 1
    fi
    # A developer's untracked notes, screenshots and scripts can have one
    # of the permitted suffixes. Never include them implicitly in a release.
    if ! cmp -s "$tmp/files" "$tmp/index"; then
        echo 'Omitting untracked files from the source archive. Stage intended additions with git add.' >&2
    fi
    mv -- "$tmp/index" "$tmp/files"
fi
# Identify the NAS package and graphical installer inputs, independently of
# screenshots, website-only work, metadata for the relay and test fixtures.
# Keep the console manual here: it is installed as README.Debian.
grep -zE '^(cmd/|internal/|gnapp/|cloud/(link|protocol)/|installer/|packaging/|go\.mod$|LICENSE$|docs/CONSOLE\.md$|scripts/(build|build-installer|build-images|install|make-image|make-iso|offline|preflight|prepare-images|source|version)\.sh$)' "$tmp/files" \
    | grep -zvE '_test\.go$' >"$tmp/inputs"
hash=$(xargs -0 sha256sum -- <"$tmp/inputs" | sha256sum | cut -d' ' -f1)
revision=local
epoch=
if [[ -d .git || -f .git ]]; then
    if revision=$(git rev-parse --verify HEAD 2>/dev/null); then
        if git diff --quiet --no-ext-diff HEAD --; then
            epoch=$(git show -s --format=%ct HEAD)
        else
            revision=$revision-dirty
        fi
    else
        revision=local
    fi
elif [[ -f BUILD-INFO && ! -L BUILD-INFO ]]; then
    [[ $(stat -c %s BUILD-INFO) -le 180 ]] || exit 1
    IFS=. read -r previous rev digest extra <BUILD-INFO
    if [[ $digest == "$hash" && -z $extra ]]; then
        epoch=$previous
        revision=$rev
    fi
fi
if [[ -n ${ZSLMNAS_BUILD_EPOCH:-} ]]; then
    epoch=$ZSLMNAS_BUILD_EPOCH
elif [[ -z $epoch ]]; then
    epoch=$(xargs -0 stat -c %Y -- <"$tmp/inputs" | sort -n | tail -1)
fi
[[ $epoch =~ ^[0-9]{1,10}$ && $revision =~ ^(local|([0-9a-f]{40}|[0-9a-f]{64})(-dirty)?)$ && $hash =~ ^[0-9a-f]{64}$ ]] || { echo 'invalid build metadata' >&2; exit 1; }
printf '%s.%s.%s\n' "$epoch" "$revision" "$hash" >"$tmp/BUILD-INFO"
if [[ $out == --build-info ]]; then
    cat "$tmp/BUILD-INFO"
    exit 0
fi
tar --format=gnu --numeric-owner --owner=0 --group=0 --mode='u+rwX,go+rX,go-w' \
    --mtime="@${SOURCE_DATE_EPOCH:-1798416000}" --no-recursion --transform="s|^|$name/|" \
    -cf - --null --verbatim-files-from -T "$tmp/files" -C "$tmp" BUILD-INFO | gzip -n -9 >"$tmp/source.tar.gz"
install -m644 "$tmp/source.tar.gz" "$out/$name.tar.gz"
