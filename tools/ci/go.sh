#!/bin/bash
# The Go project publishes this SHA-256 at https://go.dev/dl/.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}"
[[ $EUID != 0 && $(uname -m) == x86_64 ]]
file=go1.27.5.linux-amd64.tar.gz
hash=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
base=$(mktemp -d "$RUNNER_TEMP/go-toolchain.XXXXXXXX")
cd "$base"
curl -q --proto '=https' -fsS --max-time 300 --retry 3 --max-filesize 100000000 -o "$file" "https://dl.google.com/go/$file"
printf '%s  %s\n' "$hash" "$file" | sha256sum --strict -c -
tar -xzf "$file"
"$base/go/bin/go" version
echo "$base/go/bin" >>"$GITHUB_PATH"
