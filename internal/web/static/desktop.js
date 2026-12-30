import {$,$$,state,admin,demo,api,esc,icon,tile,register,apps,openApp,attempt,notice,hideAll,closePopup,popup,menuItem,field,action,view,roleName,signOut} from './core.js'
import {avatar,setAvatar} from './icons.js'
import {dashboard,sync,showAlerts} from './overview.js'
import {files,trash} from './files.js'
import {storage,services,plugins,downloads,virtual} from './system.js'
import {loadTheme} from './theme.js'
import {policy,settings,events} from './accounts.js'
import {market,refreshApps} from './market.js'
import {shares} from './shares.js'
import {appliance} from './appliance.js'
import {remote} from './remote.js'
import {challengeForm} from './protection.js'
import {resumeReboot} from './reboot.js'
import {terminal} from './console.js'

register('dashboard','系统概览',[820,608],dashboard)
register('files','文件管理',[965,620],files)
register('storage','存储管理',[950,720],storage,true)
register('downloads','下载中心',[820,550],downloads,true)
register('market','应用商店',[928,775],market)
register('shares','文件共享',[790,625],shares)
register('system','系统管理',[920,760],appliance,true)
register('remote','远程访问',[836,638],remote,true)
register('plugins','存储工具',[905,600],plugins,true)
register('vm','虚拟机',[910,615],virtual,true)
register('terminal','Web SSH',[860,560],terminal,true)
register('services','系统服务',[890,610],services,true)
register('policy','用户与权限',[952,634],policy,true)
register('events','活动日志',[816,585],events)
register('trash','回收站',[810,550],trash)
register('settings','设置',[786,665],settings)

const get=id=>state.apps.get(id)
const titles=ids=>ids.filter(id=>apps().includes(get(id)))
const appButton=(id,size,label=false)=>`<button data-app="${id}" class="app-link" aria-label="${esc(get(id).title)}">${tile(id,size)}<span class="${label?'':'tooltip'}">${esc(get(id).title)}</span></button>`
const defaults=['dashboard','files','storage','downloads','market','vm','terminal','settings']

function drawDock(){
 const extras=[...state.windows.keys()].filter(id=>!defaults.includes(id))
 $('#dock').innerHTML=`<button class="app-link popup-trigger" data-do="launch" aria-label="全部应用">${tile('grid',52)}<span class="tooltip">全部应用</span></button><i></i>${titles(defaults).map(id=>appButton(id,52)).join('')}${extras.length?'<i></i>'+extras.map(id=>appButton(id,52)).join(''):''}`
}
function clock(){
 const now=new Date()
 if($('#day'))$('#day').textContent=(now.getMonth()+1)+'月'+now.getDate()+'日 周'+'日一二三四五六'[now.getDay()]
 if($('#time'))$('#time').textContent=now.toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit',hour12:false})
}
function launcher(anchor){
 const node=$('#popup')
 if(!node.hidden&&node.classList.contains('launcher')){closePopup();return}
 const html=`<label class="finder">${icon('search',16)}<input aria-label="查找应用" placeholder="搜索应用" autocomplete="off"></label>
  <div>${apps().map(x=>`<button data-act="${x.id}" class="${state.windows.has(x.id)?'running':''}">${tile(x.id,48)}<span>${esc(x.title)}</span></button>`).join('')}</div>`
 popup(html,anchor,id=>openApp(id),'launcher')
 const input=$('input',node)
 input.focus()
 input.oninput=()=>$$('[data-act]',node).forEach(b=>b.hidden=!(b.textContent+b.dataset.act).toLowerCase().includes(input.value.toLowerCase()))
 input.onkeydown=e=>{if(e.key==='Enter')$('[data-act]:not([hidden])',node)?.click()}
}
function accountMenu(anchor){
 popup(`<div class="user-summary">${avatar(40)}<div><strong>${esc(state.me.user)}</strong><small>${roleName(state.me.role)}</small></div></div><hr>
  ${menuItem('settings','settings','个人设置')}${admin()?menuItem('policy','users','用户与权限'):''}${menuItem('events','log','活动日志')}<hr>${menuItem('logout','logout','退出登录')}`,anchor,id=>id==='logout'?signOut():openApp(id),'account-pop')
}
function showAbout(){
 view('关于 作死Nas',`<div class="about"><img src="/logo.svg" alt=""><h2>作死Nas</h2><p>v${esc(state.me.version)} · MIT License</p><p>非盈利组织作死联萌 · zslm.org</p></div>
 <p>${demo()?'当前为本机演示。磁盘、系统状态、终端、服务和虚拟机为模拟数据。临时文件、账户权限与内置插件可以实际操作。退出演示程序后数据会清理。':'本机管理界面由 作死Nas 提供。建议定期验证独立备份，并将管理网络与其他网络隔离。'}</p>
 <p class="muted">双击窗口标题栏可最大化。按 Alt + M 最小化，Alt + 空格打开全部应用。</p>`)
}
function desktop(){
 loadTheme()
 setAvatar(state.me.avatar)
 $('#login').hidden=true;$('#desktop').hidden=false
 $('#bar').innerHTML=`<div><button class="brand" data-do="home" title="显示桌面"><img src="/logo.svg" alt="">作死Nas</button><b></b>
   <button data-do="launch" class="popup-trigger launch-top">${icon('grid',15)}应用${icon('chevron',13)}</button>
   <button data-do="windows" class="popup-trigger window-top">窗口</button>
   ${state.me.remote?'<button data-do="about" class="demo-label">远程访问</button>':demo()?'<button data-do="about" class="demo-label">演示模式</button>':''}</div>
   <div><button data-do="connect" id="connectivity" title="网络连接">${icon('wifi',18)}</button>
   <button data-do="notices" class="bell" title="系统通知">${icon('bell',18)}<i hidden></i></button><b></b>
   <button data-do="date" class="bar-time popup-trigger"><span id="day"></span><strong id="time"></strong></button>
   <button data-do="user" class="profile popup-trigger" aria-label="账户">${avatar(29)}${icon('chevron',13)}</button></div>`
 const shortcuts=titles(admin()?['files','storage','market','system','trash']:['files','market','events','trash','settings'])
 $('#shortcuts').innerHTML=shortcuts.map(id=>appButton(id,54,true)).join('')
 drawDock()
 let previous=state.windows.size
 document.addEventListener('windowchange',()=>{
  if(state.windows.size!==previous){
   previous=state.windows.size
   drawDock()
   for(const [id,w] of state.windows){
    const b=$('#dock [data-app="'+id+'"]')
    b?.classList.add('open')
    b?.classList.toggle('focused',w===state.top&&!w.el.hidden)
   }
  }
 })
 clock();setInterval(clock,10000)
 const dispatch=e=>{
  const btn=e.target.closest('button')
  if(!btn)return
  const id=btn.dataset.app
  if(id){
   const w=state.windows.get(id)
   if(w&&w===state.top&&!w.el.hidden&&btn.closest('#dock'))w.minimize()
   else openApp(id)
   return
  }
  switch(btn.dataset.do){
   case 'launch':launcher(btn);break
   case 'user':accountMenu(btn);break
   case 'home':hideAll();break
   case 'about':showAbout();break
   case 'notices':showAlerts();break
   case 'connect':openApp('dashboard');break
   case 'date':
    popup(`<div class="today"><b>${new Date().toLocaleDateString('zh-CN',{dateStyle:'full'})}</b><small>${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)}</small></div>`,btn,()=>{});break
   case 'windows':
    popup(menuItem('home','home','显示桌面')+'<hr>'+[...state.windows.keys()].map(id=>menuItem(id,id==='files'?'folder':id,get(id).title)).join(''),btn,id=>openApp(id));break
  }
 }
 for(const selector of ['#bar','#shortcuts','#dock'])$(selector).addEventListener('click',dispatch)
 $('#area').addEventListener('contextmenu',e=>{
   if(e.target.closest('.win'))return
   e.preventDefault()
   popup(menuItem('dashboard','dashboard','系统概览')+menuItem('files','folder','打开文件管理')+'<hr>'+menuItem('settings','settings','桌面设置')+menuItem('about','info','关于 作死Nas'),e,id=>id==='about'?showAbout():openApp(id))
 })
 document.addEventListener('keydown',e=>{
   if(e.altKey&&e.code==='Space'&&!$('dialog[open]')){e.preventDefault();launcher($('.launch-top'))}
 })
 openApp('dashboard')
 if(state.me.ports&&location.hash==='#web-port')import('./ports.js').then(m=>m.configurePort()).catch(e=>notice(e.message,true))
 refreshApps().catch(()=>{})
 setInterval(()=>{if(!document.hidden&&!state.restarting)sync(true).catch(()=>{})},3000)
 document.addEventListener('visibilitychange',()=>{if(!document.hidden)sync(true).catch(()=>{})})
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
 const area=$('#login')
 area.hidden=false
 area.innerHTML=`<form class="welcome glass ${managed?'enroll':''}">
  <div class="login-logo"><img src="/logo.svg" alt="">作死Nas</div>
  <h1>${setup?'设置你的 NAS':needOTP?'双因素验证':'欢迎回来'}</h1>
  <p>${setup?'请在可信网络核对 HTTPS 指纹。首个注册成功的人将成为管理员。':needOTP?(challenge.emailOTP?(challenge.sent?'请输入邮箱收到的 6 位验证码或一次性恢复码。':'邮件暂未送达，请使用恢复码或稍后重试。'):'输入动态口令或一次性恢复码。'):'登录作死Nas 桌面'}</p>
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
