#!/bin/bash
# Only the publish job receives a token. Do not execute uploaded assets.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $# == 3 && ( $3 == true || $3 == false ) ]]
mode=$1
out=$(realpath -e -- "$2")
v=$(./scripts/version.sh)
tag=v$v
[[ ${GITHUB_REPOSITORY:-} =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && ${GITHUB_SHA:-} =~ ^[a-f0-9]{40}$ ]]
./scripts/check-assets.sh --verify "$mode" "$v" "$out"
args=(--repo "$GITHUB_REPOSITORY")
# A tag or a previous draft must never be repointed or overwritten.
refs=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$tag" --jq '.[].ref')
existing=$(gh release list "${args[@]}" --limit 1000 --json tagName --jq '.[].tagName')
if grep -Fxq "refs/tags/$tag" <<<"$refs" || grep -Fxq "$tag" <<<"$existing"; then
    echo "$tag already exists; inspect the release or increment internal/version/version.go." >&2
    exit 1
fi
if [[ $3 == false ]]; then args+=(--draft); fi
case "$mode" in
    full)    description='全新安装使用 ISO，已有 Debian 13 使用安装包。另附面向熟练用户的整盘镜像。';;
    installer) description='适用于全新、专用的 Debian 13 amd64 主机。此版本只附安装包。';;
    source)  description='本次提供完整的可构建源码及工具脚本。';;
esac
notes=$(printf '%s\n\n%s\n\n%s\n\n%s' "$description" \
    '下载前核对仓库与版本，使用 SHA256SUMS 校验。安装系统会清空所选磁盘。' \
    '首次注册即可成为管理员。请在可信网络上立即完成初始化。' \
    "[安装指南](https://github.com/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/docs/INSTALL.md) · [源码构建](https://github.com/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/docs/BUILD.md)")
gh release create "$tag" "${args[@]}" --target "$GITHUB_SHA" --title "Go NAS $tag" --notes "$notes" "$out"/*
