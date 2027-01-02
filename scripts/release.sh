#!/bin/sh
# Produce an offline, reproducible installation kit from this checkout.
# No keys, local repository metadata or unrelated output files are copied.
set -eu
umask 022
cd "$(dirname "$0")/.."
export LC_ALL=C TZ=UTC
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1798416000}"
out=${1:-dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)
temp=$(mktemp -d)
temp=$(realpath -e -- "$temp")
trap 'rm -rf -- "$temp"' EXIT
trap 'exit 1' HUP INT TERM
. ./scripts/offline.sh
release_tree "$temp"
./scripts/build.sh "$temp/bin"
version=$(dpkg-deb -f "$temp"/bin/zslm-nas_*_amd64.deb Version)
name="zslm-nas-$version-install-amd64"
kit=$temp/$name
deb=zslm-nas_${version}_amd64.deb
mkdir "$kit"
install -m644 "$temp/bin/$deb" "$kit/"
install -m755 "$temp/bin/install.sh" "$temp/bin/make-image.sh" "$temp/bin/preflight.sh" "$kit/"
install -m644 LICENSE packaging/GO-LICENSE "$kit/"
for doc in README.md SECURITY.md CONTRIBUTING.md website/README.md cloud/README.md docs/*.md docs/images/*.png \
           packaging/GO-LICENSE scripts/install.sh scripts/make-image.sh scripts/preflight.sh; do
    [ "$doc" != docs/images/store.png ] || continue
    install -Dm644 "$doc" "$kit/help/$doc"
done
install -m644 LICENSE "$kit/help/"
stamp=$(./scripts/source.sh --build-info)
(
    cd "$kit"
    digest=$(sha256sum "$deb" | cut -d' ' -f1)
    cat >START.txt <<TEXT
作死Nas  $version   |   Debian 13 amd64
构建信息  $stamp

先核对安装包来源。安装包外层的 SHA-256 必须从独立可信渠道取得。
进入解压后的本目录，执行 sha256sum -c SHA256SUMS 核对内部文件。
完整安装说明在 help/docs/INSTALL.md。请先阅读并准备备份和本机控制台。

在全新 Debian 13 专用机的本机文本控制台使用以下命令。
已经是本机 root 时可以去掉 sudo。请勿通过远程 SSH 安装。
此操作会接管 SSH、APT 源、系统更新和管理员账户，禁止 root 远程登录。
sudo ./install.sh --dedicated ./$deb $digest

要制作包含操作系统的完整磁盘镜像，在已准备好的隔离 Debian 13 构建机使用以下命令。
sudo ./make-image.sh ./$deb $digest ./zslm-nas.img

只选择一种方式。镜像用作独立系统盘。写到实体设备前确认目标与备份。
首次启动请核对本机屏幕上的 HTTPS 证书指纹，在可信网络中用浏览器创建管理员。最先完成注册的人将取得管理权。
没有默认登录口令。勿将管理端口暴露在公网。
TEXT
    find . -type f ! -name SHA256SUMS -print0 >"$temp/inputs"
    sort -z "$temp/inputs" >"$temp/sorted"
    xargs -0 sha256sum <"$temp/sorted" >SHA256SUMS
    sha256sum --quiet -c SHA256SUMS
)
tar --sort=name --format=gnu --numeric-owner --owner=0 --group=0 \
    --mtime="@$SOURCE_DATE_EPOCH" -C "$temp" -cf "$temp/kit.tar" "$name"
gzip -9n -c "$temp/kit.tar" >"$temp/$name.tar.gz"
install -m644 "$temp/$name.tar.gz" "$out/"
cd "$out"
sha256sum "$name.tar.gz" >"$name.tar.gz.sha256"
cat "$name.tar.gz.sha256"
