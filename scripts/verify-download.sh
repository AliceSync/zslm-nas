#!/bin/bash
# Verify one local file. The trust input must come from an independent source.
# Never run the downloaded artifact or use any manifest row as a path.
set -euo pipefail
export LC_ALL=C
umask 077
fail() { printf 'zslm-nas: %s\n' "$*" >&2; exit 1; }
[[ $# == 3 ]] || fail 'usage: verify-download.sh --sha256 TRUSTED_HASH FILE | --signers ALLOWED_SIGNERS FILE'
file=$3
name=${file##*/}
version='(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})'
nas="^zslm-nas-$version-(source\\.tar\\.gz|install-amd64\\.(iso|tar\\.gz)|disk-amd64\\.img\\.xz|website\\.tar\\.gz)$"
relay="^zslm-nas-server-$version-linux-(amd64|arm64)\\.tar\\.gz$"
[[ $name =~ $nas || $name =~ $relay ]] || fail 'unexpected release filename'
[[ -f $file && ! -L $file && -s $file && $(stat -c %s -- "$file") -lt 2147483648 ]] ||
    fail 'missing, empty, linked or oversized download'
case $1 in
    --sha256)
        [[ $2 =~ ^[a-fA-F0-9]{64}$ ]] || fail 'expected 64 hexadecimal digits'
        expected=${2,,}
        ;;
    --signers)
        [[ -s $2 && -f $2 && ! -L $2 ]] || fail 'trusted allowed_signers file required'
        dir=$(dirname -- "$file")
        tmp=$(mktemp -d)
        trap 'rm -rf -- "$tmp"' EXIT
        trap 'exit 1' INT HUP TERM
        for part in SHA256SUMS SHA256SUMS.sig; do
            [[ -f $dir/$part && ! -L $dir/$part ]] || fail "missing $part"
            head -c 65537 -- "$dir/$part" >"$tmp/$part"
            [[ -s $tmp/$part && $(stat -c %s -- "$tmp/$part") -le 65536 ]] || fail "invalid $part size"
        done
        ssh-keygen -Y verify -f "$2" -I zslm-nas -n zslm-nas.release.v1 \
            -s "$tmp/SHA256SUMS.sig" <"$tmp/SHA256SUMS" || fail 'release signature verification failed'
        expected=
        row='^([0-9a-f]{64})  ([a-z0-9.-]+)$'
        while IFS= read -r line || [[ -n $line ]]; do
            [[ $line =~ $row ]] || fail 'invalid signed checksum row'
            if [[ ${BASH_REMATCH[2]} == "$name" ]]; then
                [[ -z $expected ]] || fail 'duplicate signed checksum'
                expected=${BASH_REMATCH[1]}
            fi
            printf '%s\n' "$line"
        done <"$tmp/SHA256SUMS" >"$tmp/parsed"
        cmp -s "$tmp/SHA256SUMS" "$tmp/parsed" || fail 'invalid signed checksum encoding'
        [[ -n $expected ]] || fail 'download absent from signed manifest'
        ;;
    *) fail 'choose --sha256 or --signers' ;;
esac
actual=$(sha256sum <"$file")
[[ ${actual%% *} == "$expected" ]] || fail "SHA-256 mismatch for $name"
printf '%s: OK\n' "$name"
