import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {runInNewContext} from 'node:vm'

const source = readFileSync(new URL('../website/releases.js', import.meta.url), 'utf8')
const select = runInNewContext(source + '\nreleaseFiles', {}, {timeout:1000})
const repo = 'AliceSync/zslm-nas'

function release(v, suffixes, owner = repo) {
  const tag = 'v'+v
  const urls = ['SHA256SUMS', ...suffixes.map(s => 'zslm-nas-'+v+'-'+s)]
  const assets = urls.map(name => ({
    name, state:'uploaded', size:1048576,
    browser_download_url:'https://github.com/'+owner+'/releases/download/'+tag+'/'+name
  }))
  return {tag_name:tag, draft:false, prerelease:false, assets}
}
const kit = 'install-amd64.tar.gz'
const iso = 'install-amd64.iso'
const raw = 'disk-amd64.img.xz'
const src = 'source.tar.gz'

test('website resolves source-only, installer and full releases independently', () => {
  const matches = select(repo, [
    release('1.0.1',[src]), release('0.9.8',[iso,raw,kit]), release('0.10.0',[iso,raw,kit]),
    release('1.0.0',[kit]), {...release('1.1.0',[iso,kit]), draft:true},
    {...release('2.0.0',[iso,kit]), prerelease:true}
  ])
  assert.equal(matches.iso.version,'0.10.0')
  assert.equal(matches.raw.version,'0.10.0')
  assert.equal(matches.installer.version,'1.0.0')
  assert.equal(matches.source.version,'1.0.1')
  assert.equal(matches.iso.checksums,'https://github.com/AliceSync/zslm-nas/releases/download/v0.10.0/SHA256SUMS')
})

test('website reads only a strict machine build footer and ignores development tags', () => {
  const row = release('0.9.0',[kit])
  const marker = '<!-- zslm-nas-build=1700000000.'+'a'.repeat(40)+'.'+'b'.repeat(64)+' -->'
  const dev = release('0.9.0-dev.20270101.131001-ffffffffffff.installer',[kit])
  const item = body=>select(repo,[dev,{...row,body}]).installer
  assert.equal(item('发行说明\n'+marker+'\r\n').build,'20231114.221320-bbbbbbbbbbbb')
  for(const body of [marker+'<a>', marker+marker, marker.replace('.a','.local.'), null, 12]) {
    assert.equal(item(body).build,'')
    assert.equal(item(body).version,'0.9.0')
  }
})

test('download requires the matching release, host, file, size and checksum list', () => {
  for (const mutate of [
    r=>r.assets.shift(), r=>r.assets[1].size=0, r=>r.assets[1].state='new',
    r=>r.assets.push(r.assets[1]), r=>r.assets[1].size=2**31,
    r=>r.tag_name='v1.2.3/../../outside', r=>r.assets[1].name+='1',
    r=>r.assets[1].browser_download_url='https://example.invalid/file',
    r=>r.assets[0].browser_download_url='javascript:alert(1)'
  ]) {
    const r = release('1.2.3',[iso])
    mutate(r)
    assert.equal(select(repo,[null,{},r]).iso, undefined)
  }
  assert.equal(select(repo,[release('1.02.3',[iso])]).iso,undefined)
  const r = release('1.2.3',[iso],'example/my-nas')
  assert.equal(select(repo,[r]).iso,undefined)
  assert.match(select('example/my-nas',[r]).iso.url,/^https:\/\/github\.com\/example\/my-nas\/releases\//)
  assert.equal(Object.keys(select('../bad',[r])).length,0)
})

test('server tags cannot replace NAS downloads and both relay architectures must verify', () => {
  const build = v => {
    const r = release(v,['linux-amd64.tar.gz','linux-arm64.tar.gz'])
    r.tag_name = 'server-v'+v
    for (const a of r.assets) {
      a.name = a.name.replace('zslm-nas-','zslm-nas-server-')
      a.browser_download_url = 'https://github.com/'+repo+'/releases/download/'+r.tag_name+'/'+a.name
    }
    return r
  }
  const stable = build('1.0.0')
  const incomplete = build('2.0.0')
  incomplete.assets.pop()
  const mixed = [release('0.5.0',[iso,kit]),stable,incomplete,{...build('3.0.0'),draft:true}]
  const relay = select(repo,mixed,true)
  assert.deepEqual(Object.keys(relay).sort(),['amd64','arm64'])
  assert.match(relay.amd64.url,/server-v1\.0\.0\/zslm-nas-server-1\.0\.0-linux-amd64\.tar\.gz$/)
  assert.equal(relay.amd64.checksums,relay.arm64.checksums)
  assert.deepEqual(Object.keys(select(repo,mixed)).sort(),['installer','iso'])
  stable.assets[1].browser_download_url = 'https://example.invalid/file'
  assert.deepEqual(Object.keys(select(repo,mixed,true)),[])
})
