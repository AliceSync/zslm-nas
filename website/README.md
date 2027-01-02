# 静态官网

从项目根目录执行。第一个参数为尚不存在的输出目录，第二个参数为提供发行附件的 GitHub 仓库。省略仓库时优先使用 `GITHUB_REPOSITORY`，否则为 `AliceSync/zslm-nas`。

```sh
./scripts/build-site.sh dist/website AliceSync/zslm-nas
python3 -m http.server --bind 127.0.0.1 --directory dist/website 8080
```

打开 [首页](http://127.0.0.1:8080/)、[安装指南](http://127.0.0.1:8080/install.html) 和 [自建中继](http://127.0.0.1:8080/cloud.html)。部署时将 **dist/website 内的全部文件**复制到任意静态站点目录，保留 `assets/` 和文件名。支持域名根目录及子目录。使用 HTTPS 并将 `index.html` 设为首页。无需 Node.js、数据库、后端代理或服务器端令牌。

- `index.html`、`install.html`、`cloud.html` 是页面模板，导航和页脚在 `header.html`、`footer.html`。样式、逻辑和项目插图随站点提供。部署构建产物，不要直接部署模板目录。
- 下载页由访客浏览器匿名查询 GitHub Releases。最近 100 条记录中按附件类型独立选择最高正式版本，系统页识别 `v主.次.补丁`，ISO、安装包、源码包和整盘镜像独立选择。中继页识别 `server-v主.次.补丁`，要求同一版本的 amd64 和 arm64 附件齐全。所有下载都校验预期文件名、同版本 `SHA256SUMS` 的存在和仓库 URL。访问者仍需自行核对摘要。访客从 GitHub 直接下载，站点不储存或转发镜像。
- 仓库尚无发行、接口超时或被限流时保留 GitHub Releases 入口与本地安装指南。若服务器另设 CSP，允许 `connect-src https://api.github.com`。站点不加载第三方脚本、字体或分析服务。
- 对带有效构建标记的系统发行记录，下载卡片会显示对应构建号。开发预发布仍可从 GitHub 的全部版本进入。页面不渲染发行记录的 HTML，也不代替发布签名校验。
- fork 后使用自己的 `owner/repository` 重新构建。新增正式发行时不需要重新部署页面。更改指南、截图、仓库或版本示例时需重新构建。

[安装指南](../docs/INSTALL.md) · [GitHub 发行](../docs/RELEASE.md)
