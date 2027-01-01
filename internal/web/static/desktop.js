import {$,$$,state,admin,demo,api,esc,icon,tile,register,apps,openApp,attempt,notice,hideAll,closePopup,popup,menuItem,field,action,view,roleName,signOut} from './core.js'
import {avatar,setAvatar} from './icons.js'
import {dashboard,sync,showAlerts} from './overview.js'
import {transferPopup} from './transfers.js'
import {fileWindows} from './core.js'
import {files,adminFiles} from './files.js'
import {storage,services,plugins} from './system.js'
import {shop} from './shop.js'
import {docker} from './docker.js'
import {virtual} from './virtual.js'
import {loadPins,pins,pinTitle,pinDetails,pinGlyph,followPin,shortcutMenu} from './shortcuts.js'
import {loadTheme} from './theme.js'
import {policy,settings} from './accounts.js'
import {events} from './logs.js'
import {autoTaskWindow,discoverAddons} from './autotask.js'
import {appliance,powerAction} from './appliance.js'
import {challengeForm} from './protection.js'
import {resumeReboot} from './reboot.js'
import {terminal,vncWindow} from './console.js'

register('dashboard','系统概览',[820,608],dashboard)
register('files','我的文件',[965,620],files)
register('sync','同步状态',[752,610],()=>openApp('sync'),false,{hidden:true})
register('adminfiles','文件管理',[988,648],adminFiles,true)
register('storage','存储管理',[950,720],storage,true)
register('system','系统设置',[920,760],appliance,true)
register('autotask','AutoTask',[1210,790],autoTaskWindow,true,{hidden:true})
register('plugins','存储工具',[842,570],plugins)
register('shop','应用商店',[930,688],shop)
register('docker','Docker',[938,672],docker,true)
register('vm','虚拟机',[935,782],virtual,true)
register('terminal','Web SSH',[860,560],terminal,true)
register('vnc','VNC',[1050,730],vncWindow,true,{hidden:true,glyph:'vm'})
register('services','系统服务',[890,610],services,true)
register('policy','用户管理',[952,634],policy,true)
register('events','日志中心',[816,585],events)
register('settings','个人设置',[786,665],settings)

const get=id=>state.windows.get(id)||state.apps.get(id)
const appButton=(id,size)=>`<button data-app="${id}" class="app-link" aria-label="${esc(get(id).title)}">${tile(get(id).glyph||id,size)}<span class="tooltip">${esc(get(id).title)}</span></button>`
function pinnedButton(p,i,place){
 const desktop=place==='desktop',title=esc(pinTitle(p)),desc=esc(pinDetails(p))
 return `<button data-place="${place}" data-pin="${i}" ${p.path?'data-folder="'+esc(p.app)+'"':'data-app="'+p.app+'"'} class="app-link" aria-label="${desc}" ${desktop?'title="'+desc+'"':''}>
   ${tile(pinGlyph(p),desktop?54:52)}${p.path?'<i class="folder-mark" aria-hidden="true">↗</i>':''}<span class="${desktop?'pin-title':'tooltip'}">${title}</span></button>`
}

let overflow=[]
function drawDock(){
 // Keep the launcher reachable at every size. The overflow menu contains
 // every hidden pin, including folders, and the window menu lists all PTYs.
 const tileSize=innerWidth<=760?49:innerWidth<=1020?46:52
 const gap=innerWidth<=1020?8:Math.min(17,Math.max(9,innerWidth/100))
 const slots=Math.max(2,Math.floor((innerWidth-64-2*gap)/(tileSize+gap))-1)
 const count=pins.dock.length>slots?slots-1:pins.dock.length
 const extraKeys=[...new Set([...state.windows.values()].map(w=>w.id==='files'?'files':w.key))].filter(id=>!pins.dock.some(p=>p.app===id&&!p.path))
 overflow=pins.dock.slice(count)
 const extras=innerWidth<=760||overflow.length?[]:extraKeys.slice(Math.max(0,extraKeys.length-(slots-count)))
 const more=overflow.length?`<button class="app-link popup-trigger dock-more" data-do="overflow" aria-label="更多快捷方式">${icon('more',25)}<span class="tooltip">更多快捷方式</span></button>`:''
 $('#dock').innerHTML=`<button class="app-link popup-trigger" data-do="launch" aria-label="全部应用">${tile('grid',52)}<span class="tooltip">全部应用</span></button>${count?'<i></i>':''}${pins.dock.slice(0,count).map((p,i)=>pinnedButton(p,i,'dock')).join('')}${more}${extras.length?'<i></i>'+extras.map(id=>appButton(id,52)).join(''):''}`
}
function overflowMenu(btn){
 const items=overflow.slice()
 const list=items.map((p,i)=>`<button data-act="${i}">${tile(pinGlyph(p),27)}<span class="clip">${esc(pinDetails(p))}</span></button>`).join('')
 popup(list+'<hr>'+menuItem('manage','settings','管理快捷方式'),btn,i=>{
  if(i==='manage')return openApp('settings',{tab:'shortcuts',place:'dock'})
  followPin(items[i])
 },'pin-popup')
}
function pinContext(e){
 const b=e.target.closest('button')
 if(!b)return false
 const {place,pin,app}=b.dataset
 const target=place?pins[place][Number(pin)]:app&&apps().some(x=>x.id===app)?{app}:null
 if(!target)return false
 e.preventDefault()
 shortcutMenu(e,target,place)
 return true
}
function clock(){
 const now=new Date()
 if($('#day'))$('#day').textContent=(now.getMonth()+1)+'月'+now.getDate()+'日 周'+'日一二三四五六'[now.getDay()]
 if($('#time'))$('#time').textContent=now.toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit',hour12:false})
}
function windowMenu(anchor){
 const create=admin()?menuItem('new-terminal','terminal','新建 SSH 标签'):''
 const items=[...state.windows.keys()].map(id=>menuItem(id,get(id).id==='files'?'folder':get(id).glyph,get(id).title)).join('')
 popup(menuItem('home','home','显示桌面')+menuItem('new-files','folder','新建文件窗口')+create+'<hr>'+items,anchor,id=>id==='new-terminal'?openApp('terminal',{newTab:true}):id==='new-files'?openApp('files'):id==='files'?openApp('files',{instance:true}):openApp(id))
}
function launcher(anchor){
 const node=$('#popup')
 if(!node.hidden&&node.classList.contains('launcher')){closePopup();return}
 const html=`<header class="launch-tools"><label class="finder grow">${icon('search',16)}<input aria-label="查找应用" placeholder="搜索应用" autocomplete="off"></label>
  <button type="button" class="btn compact" data-act="all-windows">窗口 · ${state.windows.size}</button></header>
  <div>${apps().map(x=>`<button data-act="${x.id}" class="${state.windows.has(x.id)?'running':''}">${tile(x.id,48)}<span>${esc(x.title)}</span></button>`).join('')}</div>`
 popup(html,anchor,id=>id==='all-windows'?windowMenu(anchor):openApp(id),'launcher')
 const input=$('input',node)
 node.oncontextmenu=e=>{
  const app=e.target.closest('[data-act]')?.dataset.act
  if(!node.classList.contains('launcher')||!apps().some(x=>x.id===app))return
  e.preventDefault()
  shortcutMenu(e,{app})
 }
 input.focus()
 input.oninput=()=>$$(':scope > div [data-act]',node).forEach(b=>b.hidden=!(b.textContent+b.dataset.act).toLowerCase().includes(input.value.toLowerCase()))
 input.onkeydown=e=>{if(e.key==='Enter')$(':scope > div [data-act]:not([hidden])',node)?.click()}
}
function accountMenu(anchor){
 const power=admin()&&state.me.managed
 popup(`<div class="user-summary">${avatar(40)}<div><strong>${esc(state.me.user)}</strong><small>${roleName(state.me.role)}</small></div></div><hr>
  ${menuItem('settings','settings','个人设置')}${admin()?menuItem('system','system','系统设置')+menuItem('policy','users','用户管理'):''}${menuItem('events','log','日志中心')}<hr>
  ${power?menuItem('power','power','系统操作　›','aria-haspopup="true"'):''}${menuItem('logout','logout','退出登录')}`,anchor,id=>{
   if(id==='logout')return signOut()
   if(power&&id==='power'){
    popup(menuItem('back','left','系统操作')+'<hr>'+menuItem('reboot','restart','重启')+menuItem('poweroff','power','关机'),anchor,
      act=>act==='back'?accountMenu(anchor):attempt(()=>powerAction(act)),'account-pop')
    return
   }
   openApp(id)
  },'account-pop')
}
function showAbout(){
 if(admin())return openApp('system',{tab:'about'})
 view('关于系统',`<div class="about"><img src="/logo.svg" alt=""><h2>${esc(state.me.systemName)}</h2><p>作死Nas · v${esc(state.me.version)} · MIT License</p><p>非盈利组织作死联萌 · zslm.org</p></div>`,{owner:null})
}
function desktop(){
 loadTheme()
 setAvatar(state.me.avatar)
 $('#login').hidden=true;$('#desktop').hidden=false
 $('#bar').innerHTML=`<div><button class="brand" data-do="home" title="显示桌面"><img src="/logo.svg" alt=""><span class="device-label">${esc(state.me.systemName||'作死Nas')}</span></button><b></b>
   <button data-do="launch" class="popup-trigger launch-top">${icon('grid',15)}应用${icon('chevron',13)}</button>
   <button data-do="windows" class="popup-trigger window-top">窗口</button>
   ${state.me.remote?'<button data-do="about" class="demo-label">远程访问</button>':demo()?'<button data-do="about" class="demo-label">演示模式</button>':''}</div>
   <div><button data-do="connect" id="connectivity" title="网络连接">${icon('wifi',18)}</button>
   <button data-app="sync" class="sync-menu popup-trigger" aria-label="同步状态" title="同步状态">${icon('sync',18)}<i id="file-count" hidden></i></button>
   <button data-do="notices" class="bell" title="系统通知">${icon('bell',18)}<i hidden></i></button><b></b>
   <button data-do="date" class="bar-time popup-trigger"><span id="day"></span><strong id="time"></strong></button>
   <button data-do="user" class="profile popup-trigger" aria-label="账户">${avatar(29)}${icon('chevron',13)}</button></div>`
 drawDock()
 let previous=state.windows.size
 const redraw=()=>{
  previous=state.windows.size
  drawDock()
  for(const [id,w] of state.windows){
   const b=$('#dock [data-app="'+(w.id==='files'?'files':id)+'"]')
   b?.classList.add('open')
   b?.classList.toggle('focused',w===state.top&&!w.el.hidden)
  }
 }
 document.addEventListener('windowchange',()=>{if(state.windows.size!==previous)redraw()})
 document.addEventListener('shortcutschange',()=>{
  $('#shortcuts').innerHTML=pins.desktop.map((p,i)=>pinnedButton(p,i,'desktop')).join('')
  if(!$('#popup').hidden&&$('#popup').classList.contains('pin-popup'))closePopup()
  redraw()
 })
 discoverAddons()
 attempt(loadPins)
 $('#dock').addEventListener('contextmenu',pinContext)
 $('#shortcuts').addEventListener('wheel',e=>{
  const list=$('#shortcuts')
  if(list.scrollWidth>list.clientWidth&&!e.deltaX)list.scrollLeft+=e.deltaY
 },{passive:true})
 addEventListener('resize',redraw)
 clock();setInterval(clock,10000)
 const dispatch=e=>{
  const btn=e.target.closest('button')
  if(!btn)return
  const id=btn.dataset.app
  if(btn.dataset.folder)return followPin(pins[btn.dataset.place][Number(btn.dataset.pin)])
  if(id){
   if(id==='sync'&&btn.closest('#bar'))return transferPopup(btn)
   if(id==='files'&&btn.closest('#dock')){
    const rows=fileWindows()
    if(rows.length>1)return popup(menuItem('new','folder','新建窗口')+'<hr>'+rows.map(w=>menuItem(w.key,'folder',w.title)).join(''),btn,key=>key==='new'?openApp('files'):openApp(key,{instance:true}))
    if(rows.length===1)return openApp(rows[0].key,{instance:true})
   }
   const w=state.windows.get(id)
   if(w&&w===state.top&&!w.el.hidden&&btn.closest('#dock'))w.minimize()
   else openApp(id)
   return
  }
  switch(btn.dataset.do){
   case 'launch':launcher(btn);break
   case 'overflow':overflowMenu(btn);break
   case 'user':accountMenu(btn);break
   case 'home':hideAll();break
   case 'about':showAbout();break
   case 'notices':showAlerts();break
   case 'connect':openApp('dashboard');break
   case 'date':
    popup(`<div class="today"><b>${new Date().toLocaleDateString('zh-CN',{dateStyle:'full'})}</b><small>${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)}</small></div>`,btn,()=>{});break
   case 'windows':windowMenu(btn);break
  }
 }
 for(const selector of ['#bar','#shortcuts','#dock','#desktop-widget'])$(selector).addEventListener('click',dispatch)
 $('#area').addEventListener('contextmenu',e=>{
   if(e.target.closest('.win')||pinContext(e))return
   e.preventDefault()
   popup(menuItem('dashboard','dashboard','系统概览')+menuItem('files','folder','打开文件管理')+'<hr>'+menuItem('settings','settings','桌面外观')+menuItem('shortcuts','grid','管理快捷方式')+menuItem('about','info','关于系统'),e,id=>{
    if(id==='about')return showAbout()
    if(id==='settings'||id==='shortcuts')return openApp('settings',{tab:id==='shortcuts'?'shortcuts':'desktop'})
    openApp(id)
   })
 })
 document.addEventListener('keydown',e=>{
   if(e.altKey&&e.code==='Space'&&!state.restarting){e.preventDefault();launcher($('.launch-top'))}
 })
 if(state.me.ports&&location.hash==='#web-port')import('./ports.js').then(m=>m.configurePort()).catch(e=>notice(e.message,true))
let timer
 const poll=async()=>{
  clearTimeout(timer)
  if(!document.hidden&&!state.restarting)await sync(true).catch(()=>{})
  clearTimeout(timer)
  if(!state.restarting)timer=setTimeout(poll,document.hidden?30000:4000)
 }
 document.addEventListener('visibilitychange',poll)
 poll()
 let lastActive=0
 function touched(e){
  if(!e.isTrusted||Date.now()-lastActive<60000)return
  lastActive=Date.now();api('ping').catch(()=>{})
 }
 document.addEventListener('pointerdown',touched)
 document.addEventListener('keydown',touched)
}

function login(needOTP=false,prior,challenge={},message=''){
 const setup=state.me.setup,managed=setup&&state.me.managed
 document.title=state.me.systemName||'作死Nas'
 const area=$('#login')
 area.hidden=false
 area.innerHTML=`<form class="welcome glass ${managed?'enroll':''}">
  <div class="login-logo"><img src="/logo.svg" alt=""><span>${esc(document.title)}</span></div>
  <h1>${setup?'设置你的 NAS':needOTP?'双因素验证':'欢迎回来'}</h1>
  <p>${setup?'请在可信网络核对 HTTPS 指纹。首个注册成功的人将成为管理员。':needOTP?(challenge.emailOTP?(challenge.sent?'请输入邮箱收到的 6 位验证码或一次性恢复码。':'邮件暂未送达，请使用恢复码或稍后重试。'):'输入动态口令或一次性恢复码。'):'登录管理桌面'}</p>
  ${needOTP?field('验证码','otp','','text','autocomplete="one-time-code" required autofocus'):`<label class="field"><span>${setup?'管理员名称':'账户'}</span><input autocomplete="username" name="user" placeholder="小写字母开头" pattern="[a-z][a-z0-9_\\-]{0,30}" required></label>
   <label class="field"><span>${managed?'管理员密码':'密码'}</span><input type="password" name="password" placeholder="${setup?'至少 8 个字符':'请输入密码'}" autocomplete="${setup?'new-password':'current-password'}" ${setup?'minlength="8"':''} required></label>`}
  ${setup?field('再次输入密码','repeat','','password','required'):''}
  ${managed?`<div class="enroll-sub">${icon('terminal',17)}SSH 使用相同用户名，sudo 默认共用密码。系统与服务保留名称不可用。</div>
  <div class="enroll-wide">${field('SSH 公钥（可选）','publicKey','','text','maxlength="512" placeholder="ssh-ed25519 …"')}</div>`:''}
  ${!setup&&!needOTP&&state.me.captcha?'<div class="captcha-box"></div>':''}
  <div class="form-error" role="alert">${esc(message)}</div><button class="btn primary" type="submit">${setup?'完成初始化':'登录'}${icon('arrow',18)}</button>
  ${demo()?action('进入本机演示','demo','play','flat'):''}
  ${needOTP?action('返回登录','back','left','flat'):''}
  <small>作死联萌 · zslm.org · v${esc(state.me.version)} ${demo()?'· 本机演示':'· HTTPS'}</small>
 </form>`
 const form=$('form',area)
 const box=$('.captcha-box',area),puzzle=box?challengeForm(box):null
 async function submit(data){
  const btn=$('button[type=submit]',form)
  if(btn.disabled)return
  if(puzzle&&!data.demo){
   try{data.captcha=puzzle.value()}catch(e){$('.form-error',form).textContent=e.message;return}
  }
  btn.disabled=true
  try{
   const me=await api(setup?'setup':'login',data)
   if(me.needOTP){login(true,{...data,challenge:me.challenge,captcha:me.continuation?{id:me.continuation}:undefined},me);return}
   state.me=me;form.reset();area.replaceChildren()
   sessionStorage.removeItem('loggedOut')
   desktop()
   if(me.systemError){notice(me.systemError,true);openApp('system',{tab:'ssh'})}
  }catch(e){
   if(!setup&&!puzzle&&e.message.includes('图形验证')){state.me.captcha=true;login(false,null,{},e.message);return}
   if(needOTP&&prior?.captcha){login(false,null,{},e.message+'，请重新登录。');return}
   $('.form-error',form).textContent=e.message;btn.disabled=false
   if(e.status!==429&&e.status!==403)puzzle?.load()
  }
 }
 form.onsubmit=e=>{
  e.preventDefault()
  const data=Object.fromEntries(new FormData(form))
  if(setup){if(data.password!==data.repeat){$('.form-error',form).textContent='两次密码不一致';return}delete data.repeat}
  submit({...prior,...data})
 }
 $('[data-act=demo]',form)?.addEventListener('click',()=>submit({demo:true}))
 $('[data-act=back]',form)?.addEventListener('click',()=>login())
}
async function boot(){
 try{
  if(resumeReboot())return
  state.me=await api('session')
  if(state.me.demo&&!state.me.user&&!sessionStorage.getItem('loggedOut'))state.me=await api('login',{demo:true})
  if(!state.me.user){login();return}
  desktop()
 }catch(e){
  $('#login').innerHTML=`<div class="welcome glass"><h1>连接失败</h1><p>${esc(e.message)}</p>${action('重试','retry','refresh','primary')}</div>`
  $('#login button').onclick=()=>location.reload()
 }
}
boot()
