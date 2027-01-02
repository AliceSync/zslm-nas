'use strict'

// A source-only release must not hide the most recent installable ISO.
// Construct download URLs from a known repository, version and fixed suffix.
const packages = {
  iso: ['install-amd64.iso', '下载 ISO'],
  installer: ['install-amd64.tar.gz', '下载安装包'],
  source: ['source.tar.gz', '下载源码包'],
  raw: ['disk-amd64.img.xz', '下载整盘镜像']
}

const serverPackages = {
  amd64:['linux-amd64.tar.gz','下载 amd64'],
  arm64:['linux-arm64.tar.gz','下载 arm64']
}

// Only the validated stamp is displayed. Ignore free-form release text.
function buildID(body) {
  if (typeof body !== 'string' || body.length > 65536) return ''
  const marker = '<!-- zslm-nas-build='
  const parts = body.trim().split(marker)
  if (parts.length !== 2) return ''
  const m = /^(\d{1,10})\.(?:[0-9a-f]{40}|[0-9a-f]{64})\.([0-9a-f]{64}) -->$/.exec(parts[1])
  if (!m) return ''
  const utc = new Date(Number(m[1]) * 1000).toISOString().slice(0,19)
  return utc.replace(/[-:]/g,'').replace('T','.') + '-' + m[2].slice(0,12)
}

function releaseFiles(repo, releases, server = false) {
  const prefix = server ? 'zslm-nas-server-' : 'zslm-nas-'
  const kindSet = server ? serverPackages : packages
  const tag = server ? /^server-v(\d{1,9}\.\d{1,9}\.\d{1,9})$/ : /^v(\d{1,9}\.\d{1,9}\.\d{1,9})$/
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || repo.split('/').some(n => /^\.+$/.test(n))) return {}
  const result = {}
  for (const r of releases) {
    if (!r || r.draft !== false || r.prerelease !== false || !Array.isArray(r.assets)) continue
    const match = typeof r.tag_name === 'string' && tag.exec(r.tag_name)
    if (!match) continue
    const version = match[1]
    if (version.split('.').some(n=>n.length>1 && n[0]==='0')) continue
    const base = 'https://github.com/' + repo + '/releases/download/' + r.tag_name + '/'
    const asset = name => {
      const matches = r.assets.filter(a => a && a.name === name)
      const a = matches[0]
      return matches.length === 1 && a.state === 'uploaded' && a.size > 0 && a.size < 2**31 &&
        Number.isSafeInteger(a.size) && a.browser_download_url === base + name ? a : undefined
    }
    if (!asset('SHA256SUMS')) continue
    if (server && !Object.values(kindSet).every(([suffix]) => asset(prefix + version + '-' + suffix))) continue
    const build = server ? '' : buildID(r.body)
    for (const [kind, [suffix]] of Object.entries(kindSet)) {
      const name = prefix + version + '-' + suffix
      const file = asset(name)
      if (!file) continue
      const order = version.split('.').map(n => n.padStart(9, '0')).join('')
      if (result[kind] && order <= result[kind].order) continue
      result[kind] = {order, version, build, size:file.size, url:base+name, checksums:base+'SHA256SUMS'}
    }
  }
  return result
}

async function downloads() {
  const status = document.getElementById('release-status')
  const repo = document.documentElement.dataset.repo
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 5500)
  try {
    // Anonymous metadata only. No server-side proxy, token or cookies.
    const response = await fetch('https://api.github.com/repos/' + repo + '/releases?per_page=100', {
      credentials:'omit', referrerPolicy:'no-referrer', redirect:'error', signal:controller.signal
    })
    if (!response.ok) throw new Error('GitHub Releases')
    const releases = await response.json()
    if (!Array.isArray(releases)) throw new Error('release format')
    const server = document.documentElement.dataset.download === 'server'
    const files = releaseFiles(repo, releases, server)
    for (const card of document.querySelectorAll('[data-kind]')) {
      const kind = card.dataset.kind
      const item = files[kind]
      if (!item) continue
      const link = card.querySelector('.download-link')
      link.href = item.url
      link.textContent = (server ? serverPackages : packages)[kind][1] + ' ↓'
      const mb = item.size / 1048576
      card.querySelector('.release-info').textContent = 'v' + item.version + ' · ' + mb.toFixed(mb >= 100 ? 0 : 1) + ' MiB · GitHub'
      if (item.build) {
        const build = document.createElement('span')
        build.textContent = '构建 ' + item.build
        card.querySelector('.release-info').append(build)
      }
      const sha = document.createElement('a')
      sha.href = item.checksums
      sha.textContent = 'SHA256SUMS ↗'
      card.querySelector('.related').append(sha)
      if (kind === 'installer' || kind === 'amd64') document.querySelector('[data-version]').textContent = item.version
    }
    status.textContent = Object.keys(files).length ?
      '各类型分别显示最近 100 条发行记录中可用的最高正式版本。文件从 GitHub 直接下载。' :
      '尚未找到带校验清单的正式附件。请查看 GitHub 发行记录或从源码构建。'
  } catch {
    status.textContent = '暂时无法读取版本列表。请打开 GitHub Releases，在对应版本的 Assets 中下载文件和 SHA256SUMS。'
  } finally {
    clearTimeout(timeout)
  }
}

if (typeof document !== 'undefined') downloads()
