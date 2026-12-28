// Offline acceptance check. Only the demo child launched here can be tested.
// Requires a trusted, matching local Chromium + ChromeDriver. No npm packages.
import {strict as assert} from 'node:assert'
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {randomBytes,createHash} from 'node:crypto'
import {resolve} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'

const binary=process.env.BROWSER_BINARY||'/usr/bin/chromium'
const port=Number(process.env.DRIVER_PORT||9515)
assert(Number.isInteger(port)&&port>0&&port<65536)
const driver='http://127.0.0.1:'+port
let session=''
async function request(path,data,method=data===undefined?'GET':'POST'){
  const res=await fetch(driver+path,{
    method,body:data===undefined?undefined:JSON.stringify(data),
    redirect:'error',headers:{'Content-Type':'application/json'},signal:AbortSignal.timeout(30000)
  })
  const {value}=await res.json()
  if(!res.ok)throw Error(value.message||value.error||res.statusText)
  return value
}
const send=(path,data,method)=>request('/session/'+session+'/'+path,data,method)
const js=(script,...args)=>send('execute/sync',{script,args})
const text=selector=>js('return document.querySelector(arguments[0])?.innerText||""',selector)
const visible=sel=>js('return !!document.querySelector(arguments[0])?.getClientRects().length',sel)
async function until(task,description,ms=8000){
  const stop=Date.now()+ms
  while(Date.now()<stop){
    const result=await task()
    if(result)return result
    await delay(65)
  }
  throw Error(description+'  '+await text('dialog[open] .form-error')+'  '+await text('.toast.bad'))
}
const has=(sel,phrase)=>until(async()=> (await text(sel)).includes(phrase),sel+' missing '+phrase)
const show=sel=>until(()=>visible(sel),'not visible '+sel)
const element=async sel=>{
  await show(sel)
  const info=await send('element',{using:'css selector',value:sel})
  return 'element/'+info['element-6066-11e4-a52e-4f735466cecf']
}
async function click(sel){
  // A view can refresh between the lookup and the native WebDriver click.
  // Only retry a stale reference, before the remote end dispatches a click.
  for(let attempt=0;;attempt++){
    try{
      const target=await element(sel)
      await send(target+'/click',{})
      return
    }catch(e){
      if(attempt>=2||!e.message.includes('stale element reference'))throw e
    }
  }
}
const keys=str=>send('actions',{actions:[{type:'key',id:'kb',actions:[...str].flatMap(value=>[{type:'keyDown',value},{type:'keyUp',value}])}]})
async function fill(sel,str){
  const target=await element(sel)
  if(await js('return document.querySelector(arguments[0]).value',sel))await send(target+'/clear',{})
  await send(target+'/value',{text:str})
}
const action=(app,name)=>click('.app-'+app+' [data-act="'+name+'"]')
const field=(name,str)=>fill('dialog[open] [name="'+name+'"]',str)
const check=sel=>click('dialog[open] '+sel)
const submit=()=>check('button[type=submit]')
const finish=async()=>{
  await submit()
  await until(async()=>!(await visible('dialog[open]')),'dialog still open')
  await until(async()=>!(await visible('.win.active [aria-busy=true]')),'app still loading')
}
const app=async id=>{
  await click('#dock [data-do=launch]')
  await click('#popup [data-act='+id+']')
  await show('.app-'+id+'.active')
}
const resize=(width,height,mobile=false)=>send('goog/cdp/execute',{
  cmd:'Emulation.setDeviceMetricsOverride',params:{width,height,deviceScaleFactor:1,mobile}
})
async function option(sel,value){
  const selected=await js(`const e=document.querySelector(arguments[0])
    e.value=arguments[1]
    e.dispatchEvent(new Event("change",{bubbles:true}))
    return e.value`,sel,value)
  assert.equal(selected,value,sel)
}
const browse=name=>click('button.file-name[title="'+name+'"]')
async function menu(path,act){
  await click('tr:has(button[title="'+path+'"]) [data-act=menu]')
  await click('#popup [data-act='+act+']')
}
async function test(){
  await has('.app-dashboard','晴海 NAS')
  await has('#bar','演示模式')
  await click('#bar .bell')
  await has('dialog','当前没有系统告警')
  await finish()
  await action('dashboard','maximize')
  await show('.app-dashboard.maximized')
  await action('dashboard','maximize')
  await action('dashboard','minimize')
  await click('#dock [data-app=dashboard]')
  await show('.app-dashboard.active')
  console.log('PASS  desktop, dock and window management')

  await app('files')
  await action('files','mkdir')
  await field('name','海岸备份')
  await finish()
  await browse('/ocean/海岸备份')
  await has('.file-main','此目录为空')
  await action('files','new')
  await field('name','one.txt')
  await field('body','晴天 <海风> & hello')
  await finish()
  await browse('/ocean/海岸备份/one.txt')
  await show('textarea.editor')
  assert.equal(await js('return document.querySelector("textarea.editor").value'),'晴天 <海风> & hello')
  await field('body','changed')
  // Hold back the deferred native close event for this dialog. The edit
  // must refresh the row synchronously with releasing the modal, even if
  // the next action arrives before that event is delivered by Chromium.
  await js(`
    window.editedRow=document.querySelector('button[title="/ocean/海岸备份/one.txt"]')
    const d=document.querySelector('dialog[open]')
    d.addEventListener('close',e=>e.stopImmediatePropagation(),{capture:true,once:true})
  `)
  await finish()
  assert.equal(await js('return !!window.editedRow && !window.editedRow.isConnected'),true,'file version was not refreshed on save')
  await js('delete window.editedRow')
  await menu('/ocean/海岸备份/one.txt','rename')
  await field('name','two.txt')
  await finish()
  const path='/ocean/海岸备份/two.txt'
  await menu(path,'copy')
  await field('target','/local')
  await finish()
  await menu(path,'trash')
  await finish()
  await has('.file-main','此目录为空')
  await app('trash')
  await action('trash','restore')
  await finish()
  await has('.app-trash','回收站是空的')
  await app('files')
  await browse(path)
  await show('textarea.editor')
  assert.equal(await js('return document.querySelector("textarea.editor").value'),'changed')
  await check('header [data-act=close]')
  await click('.app-files [data-path="/local"]')
  await show('.file-main button[title="/local/two.txt"]')
  await fill('.app-files input[type=search]','two')
  await keys('\uE007')
  await has('.app-files .search-note','two')
  await has('.file-scroll','two.txt')
  await action('files','clear')
  await until(async()=>!(await visible('.app-files .search-note')),'clear search')
  await action('files','layout')
  await show('.file-grid')
  await action('files','layout')
  await action('files','new')
  await field('name','清理测试.txt')
  await field('body','disposable')
  await finish()
  await menu('/local/清理测试.txt','trash')
  await finish()
  await app('trash')
  await action('trash','reload')
  await has('.app-trash','清理测试.txt')
  await action('trash','purge')
  await has('dialog[open]','请输入 PURGE')
  await check('header [data-act=close]')
  await has('.app-trash','清理测试.txt')
  await action('trash','purge')
  await field('confirm','PURGE')
  await finish()
  await has('.app-trash','回收站是空的')
  await app('files')
  assert.equal(await visible('.app-files [title="/local/清理测试.txt"]'),false)
  await show('.file-main button[title="/local/two.txt"]')
  console.log('PASS  Unicode files, editing, rename, copy, trash, restore, purge cancellation, confirmed purge and search')

  // Simulate an interrupted local demo request and a lost final response.
  // All other browser requests are passed through unchanged.
  await js(`
    window.nativeFetchForTest=window.fetch
    window.holdFrame=false
    window.lostAck=false
    window.frames=[]
    window.fetch=async function(url,opts){
      if(!String(url).startsWith('/api/uploads?')||opts?.method!=='PUT')return window.nativeFetchForTest(url,opts)
      const offset=Number(new URL(url,location.href).searchParams.get('offset'))
      if(offset===8*1024*1024&&!window.holdFrame){
        window.holdFrame=true
        return new Promise((_,reject)=>opts.signal.addEventListener('abort',()=>reject(new DOMException('paused','AbortError')),{once:true}))
      }
      const response=await window.nativeFetchForTest(url,opts)
      if(response.ok)window.frames.push(offset)
      if(offset===16*1024*1024&&!window.lostAck){
        await response.arrayBuffer()
        window.lostAck=true
        throw new TypeError('test connection closed after commit')
      }
      return response
    }
  `)
  const attach=(selector,value)=>js(`
    const input=document.querySelector(arguments[0])
    const data=new Uint8Array(16*1024*1024+31).fill(arguments[1])
    const transfer=new DataTransfer()
    transfer.items.add(new File([data],'续传.bin'))
    input.files=transfer.files
    input.dispatchEvent(new Event('change',{bubbles:true}))
  `,selector,value)
  await attach('.app-files input[type=file]',23)
  await until(()=>js('return window.holdFrame'),'first chunk not acknowledged',18000)
  await check('footer [data-act=close]')
  await has('.file-main','待续传')
  await action('files','partials')
  await has('dialog[open]','续传.bin')
  await attach('dialog[open] input[type=file]',24)
  await has('.uploads','已上传的部分与所选文件不一致')
  await finish()
  await action('files','partials')
  await has('dialog[open]','续传.bin')
  await attach('dialog[open] input[type=file]',23)
  await until(async()=>await visible('.file-main button[title="/local/续传.bin"]'),'resumed upload not committed',22000)
  assert.equal(await js('return window.lostAck'),true)
  assert.deepEqual(await js('return window.frames'),[0,8*1024*1024,16*1024*1024])
  await js('window.fetch=window.nativeFetchForTest')
  await menu('/local/续传.bin','detail')
  await check('[data-act=hash]')
  const checksum=createHash('sha256').update(Buffer.alloc(16*1024*1024+31,23)).digest('hex')
  await has('dialog[open] .codebox',checksum)
  await check('header [data-act=close]')
  console.log('PASS  upload pause, wrong-source refusal, resume, lost acknowledgement and full SHA-256')

  await app('downloads')
  await action('downloads','add')
  await finish()
  await has('.app-downloads','校验样本.txt')
  await show('.app-downloads [data-act=folder]')
  await action('downloads','folder')
  await has('.app-files .file-scroll','校验样本.txt')
  console.log('PASS  offline verified transfer')

  await app('storage')
  await action('storage','create')
  await field('name','safe')
  await check('input[value=sdc]')
  await check('input[value=sdd]')
  await submit()
  await show('dialog .mono')
  const phrase=await text('dialog .mono')
  assert.match(phrase,/^ERASE safe [0-9A-F]{6}$/)
  await field('confirm','wrong')
  await check('[name=accept]')
  await submit()
  await has('dialog .form-error','确认短语不匹配')
  await field('confirm',phrase)
  await finish()
  await has('.app-storage','safe')
  console.log('PASS  simulated RAID preview, mismatch rejection and commit')

  await app('plugins')
  const dedup='.app-plugins [data-num="1"]'
  await click(dedup+' [data-act=save]')
  await field('source','/ocean')
  await field('output','/local/报告')
  await finish()
  await until(()=>visible(dedup+' [data-act=report]'),'dedup report',15000)
  await click(dedup+' [data-act=report]')
  await has('dialog[open]','归档计划')
  await finish()
  await click(dedup+' [data-act=stop]')
  await finish()
  await has(dedup,'已停用')
  console.log('PASS  scoped worker, report and deactivation')

  const verify='.app-plugins [data-num="2"]'
  await click(verify+' [data-act=save]')
  await field('source','/local/报告')
  await finish()
  await until(()=>visible(verify+' [data-act=report]'),'verify baseline',15000)
  await app('files')
  await click('.app-files aside [data-path="/local"]')
  await browse('/local/报告')
  await action('files','new')
  await field('name','review.txt')
  await field('body','review this file')
  await finish()
  await has('.app-files','review.txt')
  await app('plugins')
  await click(verify+' [data-act=run]')
  await until(async()=> (await text(verify)).includes('需关注'),'integrity reminder',17000)
  await click(verify+' [data-act=report]')
  await has('dialog .report-body','已新增')
  await fill('dialog .report-search input[type=search]','review')
  await has('.report-body','review.txt')
  await check('[data-act=accept]')
  await click('dialog:last-of-type [name=review]')
  await click('dialog:last-of-type [type=submit]')
  await until(async()=>!(await visible('dialog[open]')),'baseline acceptance')
  await until(async()=>!(await text(verify)).includes('需关注'),'alert resolved')
  await click(verify+' [data-act=stop]')
  await finish()
  console.log('PASS  fixed integrity baseline, report search and explicit acceptance')

  await app('policy')
  await action('policy','addUser')
  await field('name','reader')
  const pass=randomBytes(16).toString('hex')
  await field('newPassword',pass)
  await check('input[value=family]')
  await finish()
  await has('.app-policy','reader')
  await click('.app-policy [data-tab=rules]')
  await action('policy','rule')
  await field('path','/ocean/文档')
  await option('dialog [name=subject]','user:reader')
  await option('dialog [name=bit1]','2')
  await finish()
  await has('.app-policy','/ocean/文档')
  await action('policy','rule')
  await field('path','/local')
  await option('dialog [name=subject]','user:reader')
  await option('dialog [name=bit0]','1')
  await check('[name=selfOnly]')
  await finish()
  await has('.app-policy','仅当前路径')
  await click('.app-policy [data-tab=evaluate]')
  await fill('.access-check [name=path]','/local/hidden')
  await click('.access-check .line button')
  await has('.permission-result','有效权限 · 无')
  await fill('.access-check [name=path]','/ocean/文档')
  await click('.access-check .line button')
  await has('.permission-result','有效权限')
  assert.equal(await text('.permission-result p'),'有效权限 · 浏览')
  await has('.permission-result','命中的路径规则')
  await has('.permission-result','已拒绝 读取')
  await option('.access-check [name=user]','plugin:dedup')
  await click('.access-check .line button')
  await has('.permission-result','尚未启用')
  console.log('PASS  account, group, inherited ACL, explicit deny and plugin access query')

  await app('settings')
  await click('.app-settings [data-tab=dav]')
  await action('settings','dav')
  await field('label','摄影设备')
  await field('root','/ocean/海岸备份')
  await option('dialog [name=mode]','submit')
  await submit()
  await has('dialog','WebDAV 应用令牌')
  assert.equal(await js("return /^gn_[0-9a-f]{64}$/.test(document.querySelector('dialog .codebox').textContent)"),true)
  await finish()
  await has('.app-settings','摄影设备')
  await has('.app-settings','仅投递')
  await action('settings','revokeOne')
  await finish()
  await has('.app-settings','未授权')
  assert.equal(await visible('.dav-device'),false)
  console.log('PASS  device-scoped WebDAV, one-time display, per-device revocation')

  await app('services')
  await action('services','logs')
  await show('dialog .output')
  await finish()
  await app('vm')
  await action('vm','new')
  await show('dialog [name=sha256]')
  await check('header [data-act=close]')
  await app('terminal')
  await action('terminal','connect')
  await finish()
  await has('.terminal','guest@harumi')
  await click('.terminal')
  await keys('ls\uE007')
  await has('.terminal','ocean/')
  await action('terminal','disconnect')
  console.log('PASS  service log, VM wizard and interactive demo terminal')

  for(const width of [320,390,768,1024,1440]){
    await resize(width,844,width<720)
    await delay(220) // let the viewport resize event close any open menu
    await app('dashboard')
    await delay(180)
    const fit=await js(`return ['#bar','#dock','.win.active'].every(sel=>{
      const el=document.querySelector(sel)
      const r=el.getBoundingClientRect()
      return r.x>=-1 && r.right<=innerWidth+1 && r.bottom<=innerHeight+1 && el.scrollWidth<=el.clientWidth+1
    })`)
    assert(fit,'overflow at '+width+'px')
  }
  console.log('PASS  responsive layouts from 320 to 1440 px')

  await click('#bar [data-do=user]')
  await click('#popup [data-act=logout]')
  await show('#login [name=user]')
  await fill('#login [name=user]','reader')
  await fill('#login [name=password]',pass)
  await click('#login [type=submit]')
  await show('.app-dashboard')
  assert.equal(await visible('#dock [data-app=storage]'),false)
  await app('files')
  await has('.file-main','文档')
  assert.equal(await visible('.app-files [data-act=mkdir]'),false)
  assert.equal(await visible('.app-files [data-path="/local"]'),true)
  await click('.app-files aside [data-path="/local"]')
  await has('.file-main','此目录为空')
  assert.equal(await visible('.app-files [title="/local/报告"]'),false)
  assert.equal(await visible('.app-files [title="/local/two.txt"]'),false)
  await click('.app-files aside [data-path="/ocean"]')
  await browse('/ocean/文档')
  await has('.file-main','使用说明.txt')
  assert.equal(await js('return [...document.querySelectorAll("#dock [data-app]")].some(e=>e.dataset.app==="terminal")'),false)
  console.log('PASS  sign-out, limited member sign-in and role-restricted UI')
  const errors=(await send('log',{type:'browser'})).filter(x=>x.level==='SEVERE')
  assert.deepEqual(errors,[])
  console.log('PASS  no severe browser errors')
}

const child=spawn(resolve(process.argv[2]||'dist/go-nas'),['demo','-listen','127.0.0.1:0'],{stdio:['ignore','ignore','pipe']})
const stopped=once(child,'exit')
try{
  let logs=''
  child.stderr.setEncoding('utf8')
  child.stderr.on('data',v=>{logs+=v})
  const page=(await until(()=>logs.match(/http:\/\/127\.0\.0\.1:\d+\//),'demo launch'))[0]
  const args=['--headless=new','--window-size=1440,900','--no-first-run','--no-default-browser-check',
    '--disable-background-networking','--disable-component-update','--disable-sync','--disable-default-apps',
    '--disable-breakpad','--disable-client-side-phishing-detection','--no-proxy-server','--disable-extensions',
    '--disable-dev-shm-usage','--lang=zh-CN','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']
  const result=await request('/session',{capabilities:{alwaysMatch:{
    browserName:'chrome','goog:loggingPrefs':{browser:'ALL'},'goog:chromeOptions':{binary,args}
  }}})
  session=result.sessionId
  console.log('Chromium',result.capabilities.browserVersion)
  await send('url',{url:page})
  await test()
}finally{
  if(session)await request('/session/'+session,undefined,'DELETE').catch(()=>{})
  child.kill('SIGTERM')
  await stopped
}
