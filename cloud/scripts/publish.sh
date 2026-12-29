#!/bin/bash
# Never execute content from the build artifact in the job with a write token.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $# == 2 && ( "$2" == true || "$2" == false ) && -d "$1" && ! -L "$1" ]]
[[ ${GITHUB_REPOSITORY:-} =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && ${GITHUB_SHA:-} =~ ^[a-f0-9]{40}$ ]]
out=$(realpath -e -- "$1")
v=$(./cloud/scripts/version.sh)
tag=server-v$v
./scripts/check-assets.sh --verify server "$v" "$out"
args=(--repo "$GITHUB_REPOSITORY")
refs=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$tag" --jq '.[].ref')
drafts=$(gh release list "${args[@]}" --limit 1000 --json tagName --jq '.[].tagName')
if grep -Fxq "refs/tags/$tag" <<<"$refs" || grep -Fxq "$tag" <<<"$drafts"; then
    echo "$tag already exists. Inspect the draft or update cloud/protocol/protocol.go." >&2
    exit 1
fi
if [[ "$2" == false ]]; then args+=(--draft); fi
notes=$(printf '%s\n\n%s\n\n%s' \
    '独立自建中继，适用于 Linux amd64 和 arm64。公开端口负责转发，管理页首次启动只监听本机。' \
    '从可信渠道核对 SHA-256，再解压并按指南安装。设备仍需登录各自的 NAS。' \
    "[服务端安装](https://github.com/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/cloud/README.md) · [接入 NAS](https://github.com/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/docs/CLOUD.md)")
gh release create "$tag" "${args[@]}" --target "$GITHUB_SHA" --title "Go NAS Server v$v" \
    --latest=false --notes "$notes" "$out"/*
