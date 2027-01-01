// Offline end-to-end browser test. The only server is our child process.
// Browser certificate exceptions are scoped to ephemeral SPKI fingerprints
// read from this lab, never global browser/TLS verification switches.
import {strict as assert} from 'node:assert'
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {randomBytes} from 'node:crypto'
import {totp} from './totp.mjs'
import {createInterface} from 'node:readline'
import {mkdir,writeFile} from 'node:fs/promises'
import {resolve,join} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'

const driverPort=Number(process.env.DRIVER_PORT||9515)
assert(Number.isInteger(driverPort)&&driverPort>0&&driverPort<=65535)
const driver='http://127.0.0.1:'+driverPort
const shots=process.env.RELAY_SHOTS
const pass=()=>randomBytes(20).toString('hex')
const adminPass=pass(),nasPass=pass()
const child=spawn(resolve(process.argv[2]),[],{stdio:['pipe','pipe','inherit']})
const finished=once(child,'exit')
const stream=createInterface({input:child.stdout})[Symbol.asyncIterator]()
const next=async()=>JSON.parse((await stream.next()).value)
let sid
async function request(path,data,method=data===undefined?'GET':'POST'){
 const response=await fetch(driver+path,{method,body:data&&JSON.stringify(data),headers:{'content-type':'application/json'},redirect:'error',signal:AbortSignal.timeout(30000)})
 const j=await response.json()
 if(!response.ok)throw Error(j.value?.message||'browser command failed')
 return j.value
}
const send=(path,...args)=>request('/session/'+sid+'/'+path,...args)
const js=(script,...args)=>send('execute/sync',{script,args})
const go=url=>send('url',{url})
const body=sel=>js('return document.querySelector(arguments[0])?.innerText||""',sel)
const visible=sel=>js('return !!document.querySelector(arguments[0])?.getClientRects().length',sel)
const size=(width,height)=>send('goog/cdp/execute',{cmd:'Emulation.setDeviceMetricsOverride',params:{width,height,deviceScaleFactor:1,mobile:false}})
async function wait(test,name,ms=16500){
 const end=Date.now()+ms
 while(Date.now()<end){if(await test())return;await delay(90)}
 throw Error(name+' '+await body('dialog .error')+' '+await body('dialog .form-error')+' '+await body('.toast.bad')+' '+await body('#login .form-error'))
}
const has=(sel,s)=>wait(async()=>(await body(sel)).includes(s),'missing '+s)
const show=sel=>wait(()=>visible(sel),'not visible '+sel)
async function elementID(sel){
 const ref=await send('element',{using:'css selector',value:sel})
 return ref['element-6066-11e4-a52e-4f735466cecf']
}
async function press(sel){
 // Device cards may be replaced by a background update. Retry only a
 // read-only click rejected before dispatch. Never repeat a form post.
 for(let i=0;;i++){
   await show(sel)
   try{return await send('element/'+await elementID(sel)+'/click',{})}
   catch(err){
     if(i!==0||!sel.match(/\[data-op=(refresh|detail)\]$|^\.app-system (aside )?\[data-tab=[a-z]+\]$/)||!err.message.startsWith('stale element reference'))throw err
   }
 }
}
async function fill(sel,value){
 await show(sel)
 await js('const n=document.querySelector(arguments[0]);n.value=arguments[1];n.dispatchEvent(new Event("input",{bubbles:true}));n.dispatchEvent(new Event("change",{bubbles:true}))',sel,value)
}
const dialog=key=>'dialog[open] [name="'+key+'"]'
const action=key=>press('.app-system [data-act='+key+']')
const close=()=>wait(async()=>!await visible('dialog[open]'),'dialog did not close')
const submit=()=>press('dialog[open] [type=submit]')
async function submitNAS(){
 assert.equal(await visible(dialog('password')),false,'unexpected NAS password prompt')
 await submit()
 await close()
}
async function shot(name){
 if(!shots)return
 await mkdir(shots,{recursive:true,mode:0o700})
 await delay(350)
 if(await visible('dialog[open]')||await visible('input[type=password]')||await visible('.gate .box'))throw Error('refusing sensitive screenshot')
 await writeFile(join(shots,name+'.png'),Buffer.from(await send('screenshot'),'base64'),{flag:'wx'})
}
async function widthCheck(w){
 await size(w,850)
 await delay(140)
 assert(await js('return document.documentElement.scrollWidth<=innerWidth+1'),'horizontal overflow at '+w)
}
async function start(pins){
 assert(pins.every(v=>/^[A-Za-z0-9+/]{43}=$/.test(v)))
 const options={binary:process.env.BROWSER_BINARY||'/usr/bin/chromium',args:['--headless=new','--window-size=1440,960','--no-first-run','--no-default-browser-check','--disable-background-networking','--disable-component-update','--disable-sync','--disable-default-apps','--disable-breakpad','--disable-client-side-phishing-detection','--no-proxy-server','--disable-extensions','--disable-dev-shm-usage','--lang=zh-CN','--host-resolver-rules=MAP *.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--ignore-certificate-errors-spki-list='+pins.join(',')]}
 sid=(await request('/session',{capabilities:{alwaysMatch:{browserName:'chrome','goog:loggingPrefs':{browser:'ALL'},'goog:chromeOptions':options}}})).sessionId
 await size(1360,885)
}
async function end(){
 if(sid)await request('/session/'+sid,undefined,'DELETE')
 sid=null
}
async function test(){
 const f=await next()
 await start(f.pins)
 await go(f.admin)
 await show('.gate .box code')
 const secret=await body('.gate .box code')
 assert(await js('const n=document.querySelector(".gate svg.otp-qr");return n?.getBoundingClientRect().width===212 && n.querySelector("path").getAttribute("d").length>1000 && getComputedStyle(n).stroke==="none"'),"missing local authenticator QR")
 await fill('[name=name]','alice')
 await fill('[name=password]',adminPass)
 await fill('[name=code]',totp(secret))
 await press('form [type=submit]')
 await has('.shell','设备管理')
 assert(!await visible('svg.otp-qr'))
 async function create(title){
   await press('[data-op=create]')
   await fill(dialog('name'),title)
   await fill(dialog('password'),adminPass)
   await submit()
   await has('#dialogTitle','保存设备凭据')
   const [server,id,token,pin]=await js('return [...document.querySelectorAll("dialog code")].map(el=>el.innerText)')
   assert.equal(server,f.server)
   assert.equal(token.length,81)
   await press('dialog button.primary')
   await close()
   await has('.shell',title)
   return {server,id,token,pin}
 }
 const pair=await create('家里的 NAS')
 const studio=await create('工作室')
 await widthCheck(320)
 await size(1360,885)
 console.log('PASS  local first setup, mandatory TOTP, device and token issue')
 const refreshID=await elementID('[data-op=refresh]')
 const panel=await send('window')
 const local=(await send('window/new',{type:'tab'})).handle
 await send('window',{handle:local})
 await go(f.nas)
 await has('#login','设置你的 NAS')
 for(const [n,v] of Object.entries({user:'alice',password:nasPass,repeat:nasPass}))await fill('#login [name='+n+']',v)
 await press('#login [type=submit]')
 await show('#dock [data-do=launch]')
 await press('#dock [data-do=launch]')
 await press('#popup [data-act=system]')
 await press('.app-system aside [data-tab=remote]')
 await action('bind')
 for(const [k,v] of Object.entries(pair))await fill(dialog(k),v)
 await submitNAS()
 await has('.app-system','等待管理员审批')
 const deviceKey=await js('return document.querySelector(\'.app-system [title="复制设备公钥 SHA-256"]\').dataset.value')
 await send('window',{handle:panel})
 await press('[data-op=refresh]')
 await has('.device[data-id="'+pair.id+'"]','待审批')
 assert.equal(await elementID('[data-op=refresh]'),refreshID,'background update replaced the toolbar')
 await press('.device[data-id="'+pair.id+'"] [data-op=detail]')
 await show('dialog [data-op=approve]')
 assert.equal(await body('dialog .warn code'),deviceKey)
 await press('dialog [data-op=approve]')
 await fill(dialog('password'),adminPass)
 await submit();await close()
 await send('window',{handle:local})
 await has('.app-system','核对并开放')
 await action('authorize')
 await press(dialog('approve'))
 await submitNAS()
 await has('.app-system','在线')
 await wait(async()=>!await visible('.toast'),'notice')
 console.log('PASS  real NAS login, fingerprint approval and local TLS authorization')
 const access=await js('return document.querySelector(\'.app-system [title="复制访问 ID"]\').dataset.value')
 await size(1360,885)
 assert(await visible('.app-system a[download]'))
 await shot('remote')
 await action('network')
 await show('.app-system [data-tab=proxy].active')
 await has('.app-system','系统代理')
 await press('.app-system [data-act=editProxy]')
 await fill(dialog('proxy'),'https://proxy.example.net:8443')
 await press(dialog('required'))
 await press('dialog [data-section=dns]')
 await fill(dialog('dns'),'doh')
 await fill(dialog('resolvers'),'https://dns.example.net/dns-query')
 await press('dialog [data-section=routes]')
 await fill(dialog('routeService'),'doh')
 await fill(dialog('dohMode'),'custom')
 await fill(dialog('dohAddress'),'https://proxy.example.net:9443')
 await press('dialog [data-section=hosts]')
 await fill(dialog('hosts'),'dns.example.net 192.0.2.10\nproxy.example.net 192.0.2.11')
 await submitNAS()
 await has('.app-system','保留设置')
 await press('.app-system [data-act=network-keep]')
 await submitNAS()
 await press('.app-system [data-tab=hosts]')
 await has('.app-system','dns.example.net')
 await press('.app-system [data-tab=dns]')
 await has('.app-system','dns.example.net')
 await has('.app-system','proxy.example.net:9443')
 await wait(async()=>!await visible('.toast'),'notice')
 await shot('network')
 console.log('PASS  DNS mappings, DoH via proxy and trial confirmation in isolated host adapter')
 await send('window',{handle:panel})
 await press('[data-op=refresh]')
 await has('.device[data-id="'+pair.id+'"]','在线')
 await size(1360,850)
 await shot('server')
 const device=id=>'.device[data-id="'+id+'"]'
 const details=id=>press(device(id)+' [data-op=detail]')
 const confirmPanel=async()=>{
   await fill(dialog('password'),adminPass)
   await submit()
   await close()
 }
 let spare
 for(let total=2;total<=4;total++){
   await details(pair.id)
   await press('dialog [data-op=issue]')
   await fill(dialog('days'),'12')
   await fill(dialog('password'),adminPass)
   await submit()
   await has('#dialogTitle','保存设备凭据')
   const token=await js('return document.querySelectorAll("dialog code")[2].innerText')
   assert.equal(token.length,81)
   spare=token.slice(0,16)
   await press('dialog button.primary')
   await close()
   await has(device(pair.id),'Token '+total+'/4')
   assert(!await js('return document.body.innerHTML.includes(arguments[0])',token),'token remained on page')
 }
 await details(pair.id)
 assert(await js('return document.querySelector("dialog [data-op=issue]").disabled'))
 await press('dialog [data-token="'+spare+'"] [data-op=revoke]')
 await confirmPanel()
 await has(device(pair.id),'Token 3/4')
 await has(device(pair.id),'在线')
 await details(studio.id)
 await press('dialog [data-op=pause]')
 await confirmPanel()
 await has(device(studio.id),'已暂停')
 await details(studio.id)
 await press('dialog [data-op=resume]')
 await confirmPanel()
 await has(device(studio.id),'待绑定')
 await has(device(pair.id),'在线')
 console.log('PASS  four-token limit, one-time display, spare revocation and independent device suspension')
 await press('[data-op=security]')
 await has('.shell','管理会话')
 await press('[data-op=audit]')
 await has('.shell','批准绑定')
 await press('[data-op=devices]')
 child.stdin.write('browser-pin\n')
 const {pin}=await next()
 await end()
 await start([...f.pins,pin])
 await go(f.portal)
 await has('.gate','访问你的 NAS')
 await widthCheck(320)
 await size(1336,770)
 await shot('portal')
 await fill('[name=access]',access)
 await press('#open button')
 await has('main','已到达你的 NAS')
 await press('main a')
 await has('#login','欢迎回来')
 await fill('#login [name=user]','alice')
 await fill('#login [name=password]',nasPass)
 await press('#login [type=submit]')
 await has('#bar','远程访问')
 await press('#dock [data-do=launch]')
 assert(!await visible('#popup [data-act=remote]'))
 await press('#popup [data-act=docker]')
 await has('.app-docker','请在已接管的 NAS 本地管理入口使用 Docker')
 assert(!await visible('.app-docker [data-act=pull]'))
 await press('.app-docker [data-act=closeWin]')
 await press('#dock [data-do=launch]')
 await press('#popup [data-act=system]')
 await press('.app-system aside [data-tab=remote]')
 await has('.app-system','请从本地管理地址修改远程访问设置')
 assert(!await visible('.app-system [data-act=bind]'))
 await press('.app-system aside [data-tab=access]')
 assert(!await visible('.app-system [data-tab=protection]'))
 await press('.app-system [data-tab=firewall]')
 await has('.app-system','本地管理地址')
 assert(!await visible('.app-system [data-act=fw-settings]'))
 await press('.app-system aside [data-tab=addons]')
 await has('.component-list','AutoTask')
 assert(!await visible('.component-list [data-component=docker]'))
 await press('[data-component=autotask] [data-key=overview]')
 await press('.app-system [data-key=versions]')
 await has('.app-system','此平台没有已审核的版本')
 assert(!await visible('.app-system [data-act=addon-install]'))
 await press('#dock [data-do=launch]')
 assert(!await visible('#popup [data-act=autotask]'))
 await press('#popup [data-act=adminfiles]')
 await press('.app-adminfiles aside [data-path="/ocean"]')
 await press('.app-adminfiles [data-act=folder-access]')
 await has('.folder-access','本级权限')
 await press('.folder-access [data-access=preview]')
 await has('.access-result','可执行')
 console.log('PASS  relay administrator ACL preview, unavailable add-on host without install or panel')
 const severe=(await send('log',{type:'browser'})).filter(x=>x.level==='SEVERE')
 assert.equal(severe.length,0,'browser error '+severe.map(x=>x.message.slice(0,160)).join(','))
 console.log('PASS  separate public portal, SNI passthrough, same-origin entry and NAS re-authentication')
}
try{await test()}finally{
 await end().catch(()=>{})
 child.stdin.end()
 const [code]=await finished
 assert.equal(code,0,'lab cleanup')
}
