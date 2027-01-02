// Run only against the freshly built site. Mock release metadata before
// loading the document, and leave download links unvisited.
import {strict as assert} from 'node:assert'
import {pathToFileURL} from 'node:url'
import {join} from 'node:path'
import {mkdir,writeFile} from 'node:fs/promises'

function releaseAPI(){
  if(location.protocol !== 'file:') return
  window.fetch=async (url,options)=>{
    const repo=document.documentElement.dataset.repo
    if(url!=='https://api.github.com/repos/'+repo+'/releases?per_page=100' ||
       options.credentials!=='omit'||options.redirect!=='error') throw Error('metadata request')
    if(location.search==='?offline') throw Error('offline')
    if(location.search==='?empty') return {ok:true,json:async()=>[]}
    const release=(version,files,server=false)=>{
      const tag=(server?'server-v':'v')+version
      const assets=['SHA256SUMS',...files.map(f=>(server?'zslm-nas-server-':'zslm-nas-')+version+'-'+f)]
      const body='<!-- zslm-nas-build=1700000000.'+'a'.repeat(40)+'.'+'b'.repeat(64)+' -->'
      return {tag_name:tag,body,draft:false,prerelease:false,assets:assets.map(name=>({
        state:'uploaded',name,size:1024**2,
        browser_download_url:'https://github.com/'+repo+'/releases/download/'+tag+'/'+name
      }))}
    }
    return {ok:true,json:async()=>[
      release('1.6.0',['linux-amd64.tar.gz','linux-arm64.tar.gz'],true),
      release('1.5.0',['source.tar.gz']),
      release('1.4.0',['install-amd64.tar.gz']),
      release('1.3.0',['install-amd64.tar.gz','install-amd64.iso','disk-amd64.img.xz'])
    ]}
  }
}

export async function checkWebsite(root,{send,js,click,until,resize,has}){
  const page=name=>pathToFileURL(join(root,name+'.html')).href
  const script=await send('goog/cdp/execute',{cmd:'Page.addScriptToEvaluateOnNewDocument',
    params:{source:'('+releaseAPI.toString()+')()'}})
  async function preview(name){
    // Never show fabricated example releases in distributable screenshots.
    await send('url',{url:page(name)+'?empty'})
    if(name!=='index')await has('#release-status','尚未找到')
    await js('document.querySelectorAll("img").forEach(i=>i.loading="eager")')
    await until(()=>js('return [...document.images].every(i=>i.complete && i.naturalWidth>0)'),
                'missing site image on '+name)
    assert.deepEqual(await js(`return [...document.images].filter(i=>i.src.endsWith(".png")&&
      i.hasAttribute("width")&&i.hasAttribute("height")&&
      i.naturalWidth*Number(i.getAttribute("height"))!==i.naturalHeight*Number(i.getAttribute("width")))
      .map(i=>i.getAttribute("src"))`),[], 'wrong reserved image ratio on '+name)
    const dir=process.env.SITE_SHOTS
    if(!dir)return
    await mkdir(dir,{recursive:true,mode:0o700})
    for(const width of [1280,390]){
      await resize(width,900,width===390)
      await js('return document.fonts.ready.then(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done(true)))))')
      assert(await js('return document.documentElement.scrollWidth<=innerWidth'))
      await writeFile(join(dir,name+'-'+width+'.png'),Buffer.from(await send('screenshot'),'base64'),{flag:'wx'})
    }
  }
  async function layout(){
    for(const width of [1440,820,390,320]){
      await resize(width,900,width<=390)
      const sizes=await js('return [document.documentElement.scrollWidth,innerWidth]')
      assert(sizes[0]<=sizes[1],'page overflow at '+width)
      const rows=await js(`const groups=[...document.querySelectorAll(".showcase [data-category]")]
        return [...new Set(groups.map(el=>el.offsetTop))].map(top=>groups.filter(el=>el.offsetTop===top).length)`)
      if(rows.length)assert.deepEqual(rows,width>880?[8]:[4,4],'unbalanced categories at '+width)
    }
    await resize(1280,900)
    assert.deepEqual(await js(`return [...document.querySelectorAll('a[href^="#"]')].filter(
      a=>!document.getElementById(a.hash.slice(1))).map(a=>a.hash)`),[])
  }
  async function clickInView(selector){
    // WebDriver's automatic scroll can race the site's smooth scrolling.
    await js('document.querySelector(arguments[0]).scrollIntoView({block:"center",behavior:"instant"})',selector)
    await click(selector)
  }
  async function gallery(name){
    const group=await js('return document.querySelector(\'[data-img="\'+arguments[0]+\'"]\').closest(".view-options")?.id||""',name)
    if(group&&await js('return document.getElementById(arguments[0]).hidden',group)){
      await clickInView('button[aria-controls="'+group+'"]')
      assert.equal(await js('return document.querySelectorAll(".view-options:not([hidden])").length'),1)
    }
    await clickInView('[data-img="'+name+'"]')
    await until(()=>js(`const button=document.querySelector('[data-img="'+arguments[0]+'"]')
      const img=button.closest('[data-gallery]').querySelector('figure img')
      return button.getAttribute('aria-pressed')==='true'&&img.complete&&img.naturalWidth>0&&
        img.src.endsWith('/'+arguments[0]+'.png')&&img.alt===button.dataset.alt`,name),
      'missing gallery image '+name)
  }
  try{
    await send('url',{url:page('index')})
    await layout()
    const choices=await js('return Array.from(document.querySelectorAll(".showcase [data-img]"),b=>b.dataset.img)')
    assert.equal(new Set(choices).size,choices.length)
    for(const item of ['storage','storage-tools','tool-pages','permission-pages','app-data','pool-quotas','directory-pages','packages','replace-preview','shop','addon-catalog','docker','file-jobs','memory','updates','routes','autotask','autotask-night','addon-install','night','shortcuts','trash','web-ssh','network','ups','directory-access','transfers','firewall','progress','hardware','linux-guest','cloud-remote','cloud-network'])assert(choices.includes(item))
    for(const item of choices)await gallery(item)
    await resize(320,900,true)
    await gallery('tool-pages')
    await gallery('directory-pages')
    await gallery('permission-pages')
    await gallery('directory-access')
    await gallery('ups')
    await clickInView('[data-category=access]')
    assert.equal(await js('return document.querySelector(".showcase [data-img][aria-pressed=true]").dataset.img'),'directory-access')
    assert(await js('return document.documentElement.scrollWidth<=innerWidth'))
    await gallery('desktop')
    await resize(1280,900)
    await clickInView('a[href="install.html#download"]')
    await has('#release-status','最高正式版本')
    await layout()
    const repo=await js('return document.documentElement.dataset.repo')
    const releases='https://github.com/'+repo+'/releases'
    for(const [kind,v,suffix] of [
      ['iso','1.3.0','install-amd64.iso'],['raw','1.3.0','disk-amd64.img.xz'],
      ['installer','1.4.0','install-amd64.tar.gz'],['source','1.5.0','source.tar.gz']
    ]){
      const url=releases+'/download/v'+v+'/'
      assert.deepEqual(await js(`const card=document.querySelector('[data-kind="'+arguments[0]+'"]')
        return [card.querySelector('.download-link').href,
                card.querySelector('.related [href$=SHA256SUMS]').href]`,kind),
        [url+'zslm-nas-'+v+'-'+suffix,url+'SHA256SUMS'])
    }
    await has('[data-version]','1.4.0')
    await has('[data-kind=installer] .release-info','构建 20231114.221320-bbbbbbbbbbbb')
    await gallery('install-wifi')
    await gallery('install-network')
    await send('url',{url:page('install')+'?offline'})
    await has('#release-status','暂时无法读取')
    assert.deepEqual(await js(`return [...document.querySelectorAll('.download-link')].map(a=>a.href)`),
                     Array(4).fill(releases))
    await clickInView('.cloud-link')
    await has('#release-status','最高正式版本')
    await layout()
    await has('[data-version]','1.6.0')
    for(const arch of ['amd64','arm64']){
      const base=releases+'/download/server-v1.6.0/'
      assert.deepEqual(await js(`const card=document.querySelector('[data-kind="'+arguments[0]+'"]')
        return [card.querySelector('.download-link').href,card.querySelector('.related [href$=SHA256SUMS]').href]`,arch),
        [base+'zslm-nas-server-1.6.0-linux-'+arch+'.tar.gz',base+'SHA256SUMS'])
    }
    await send('url',{url:page('cloud')+'?offline'})
    await has('#release-status','暂时无法读取')
    assert.deepEqual(await js(`return [...document.querySelectorAll('.download-link')].map(a=>a.href)`),[releases,releases])
    for(const name of ['index','install','cloud'])await preview(name)
    assert.deepEqual((await send('log',{type:'browser'})).filter(x=>x.level==='SEVERE'),[])
    console.log('PASS  website, responsive galleries, release downloads, checksum links and offline fallback')
  }finally{
    await send('goog/cdp/execute',{cmd:'Page.removeScriptToEvaluateOnNewDocument',params:script})
  }
}
