import {$,api,icon,openApp,esc,fmt,bytes,date,ago,state,admin,demo,humanPath,action,empty,pill,tool,attempt,closePopup} from './core.js'

import {observePins} from './shortcuts.js'
const pad=n=>String(n).padStart(2,'0')
const upTime=t=>`${Math.floor(t/86400)} 天 ${pad(Math.floor(t%86400/3600))} 小时 ${pad(Math.floor(t%3600/60))} 分`
const rate=n=>n>=1048576?[fmt(n/1048576),'MiB/s']:n>=1024?[fmt(n/1024),'KiB/s']:[fmt(n),'B/s']
function gauge(label,percent,color,tip){
  const val=Math.max(0,Math.min(100,Math.round(percent||0)))
  return `<div class="gauge" title="${esc(tip)}"><div><svg viewBox="0 0 80 80" aria-hidden="true">
    <circle cx="40" cy="40" r="33" stroke="var(--surface)" fill="var(--translucent)" stroke-width="7"/>
    <circle cx="40" cy="40" r="33" stroke="${color}" stroke-width="7" fill="none" pathLength="100" stroke-dasharray="${val} 100" stroke-linecap="round" transform="rotate(-90 40 40)"/>
  </svg><strong>${val}<small>%</small></strong></div><span>${label}</span></div>`
}
function chart(rows){
 const max=Math.max(1024,...rows.map(x=>Math.max(x.rx,x.tx)))*1.22
 const data=rows.slice(-60),len=Math.max(2,data.length),dx=320/(len-1)
 function curve(key){
  const v=data.map(x=>90-86*x[key]/max)
  if(v.length<2)v.push(...v)
  return v.reduce((d,y,i)=>i?d+` C${(i-.5)*dx},${v[i-1]} ${(i-.5)*dx},${y} ${i*dx},${y}`:'M0,'+y,'')
 }
 const path1=curve('rx'),path2=curve('tx')
 return `<div class="graph"><svg viewBox="0 0 320 92" preserveAspectRatio="none" role="img" aria-label="最近两分钟网络流量">
   <defs><linearGradient id="seaRx" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#3993ff" stop-opacity=".27"/><stop offset="1" stop-color="#3993ff" stop-opacity=".015"/></linearGradient>
   <linearGradient id="seaTx" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#1ecdac" stop-opacity=".22"/><stop offset="1" stop-color="#1ecdac" stop-opacity=".035"/></linearGradient></defs>
   <path d="M0 8h320M0 35h320M0 62h320M0 89h320" stroke="#d9e4f2" stroke-dasharray="3 4" fill="none"/>
   <path d="${path1} L320 92H0Z" fill="url(#seaRx)"/><path d="${path1}" fill="none" stroke="#3992ff" stroke-width="2" vector-effect="non-scaling-stroke"/>
   <path d="${path2} L320 92H0Z" fill="url(#seaTx)"/><path d="${path2}" fill="none" stroke="#1cc5a2" stroke-width="2" vector-effect="non-scaling-stroke"/>
  </svg><small>${(len-1)*2} 秒前</small><small>现在</small></div>`
}

export function volumeUsage(v){
 if(demo()&&(v.name==='ocean'||v.name==='pearl')){
  const [total,percent]=v.name==='ocean'?[4000787030016,42]:[512110190592,17]
  return {total:bytes(total),used:bytes(total*percent/100),percent}
 }
 const percent=v.total?Math.min(100,Math.round((1-v.free/v.total)*100)):0
 return {total:bytes(v.total),used:bytes(v.total-v.free),percent}
}

function space(v,idx){
 const {total,used,percent}=volumeUsage(v)
 return `<button class="usage" data-act="folder" data-path="${esc(v.path)}"><div>
 <span>${icon('disk',16)} ${esc(humanPath(v.path))}${demo()&&v.name==='ocean'?'<em>RAID 1</em>':''}</span>
 <small><b>${used}</b> / ${total}</small></div>
 <div class="meter ${percent>=90?'red':idx%2?'violet':''}" role="meter" aria-valuenow="${percent}" aria-valuemin="0" aria-valuemax="100"><i style="width:${percent}%"></i></div></button>`
}

export function labelEvent(action){
 const [k,v]=action.split(' · ')
 if(k==='存储工具扫描'){
  const label={index:'文件索引',dedup:'重复文件检查',verify:'完整性校验'}[v]
  if(typeof label==='string')return k+' · '+label
 }
 if(k==='共享协议'){
  const op={add:'添加授权',update:'修改授权',delete:'撤销授权',disable:'停用',enable:'启用',rotate:'重置密码',retry:'重启服务'}[v]
  if(typeof op==='string')return '共享协议 · '+op
 }
 const labels={'fs-check':'提交文件系统离线检查','fs-repair':'提交文件系统离线修复','recovery-open':'重新识别存储池','replace':'更换故障盘','replace-plan':'预览更换故障盘','recovery-check':'重建后检查','app-storage':'更改应用数据默认位置','pool-label':'编辑存储池名称',discover:'扫描已有池','delete-plan':'预览空池删除','destroy-plan':'预览销毁','disk-settings':'设置休眠','disk-test':'磁盘自检','smart-scan':'扫描磁盘健康','smart-settings':'更改健康计划','pool-maintenance':'维护存储池',quota:'调整个人配额',homePool:'更改默认存储池',adopt:'接管存储池',unmount:'卸载存储池',destroy:'销毁存储池','stop-maintenance':'停止维护','package-plan':'生成软件包计划','package-apply':'安装软件包',check:'检查更新',upgrade:'安装更新',settings:'保存维护计划',driver:'安装驱动',reboot:'重启',poweroff:'关机',mkdir:'新建文件夹',copy:'复制',move:'移动或重命名',trash:'移入回收站',restore:'还原',purge:'永久删除',sha256:'校验文件',plan:'预览存储计划',commit:'创建存储池',delete:'删除存储池',mount:'挂载存储卷',service:'系统服务',vm:'虚拟机操作',addUser:'新建用户',addGroup:'新建用户组',removeGroup:'移除用户组',updateUser:'调整用户',rule:'设置权限',removeRule:'移除规则',resetPassword:'重置密码',clearMFA:'重置二步验证',revokeDevices:'撤销 SFTP 设备授权',complete:'已完成',failed:'失败',cancelled:'已取消',save:'保存授权',run:'运行',accept:'采纳新基线',start:'启用',stop:'停用',remove:'移除',password:'更改密码',enableMFA:'启用动态口令',disableMFA:'关闭动态口令',signoutOthers:'撤销其他会话'}
 return v&&typeof labels[v]==='string'?k+' · '+labels[v]:action
}
function eventRow(e){
 const type=!e.ok?'warn':e.action.includes('登录')?'shield':(e.action.includes('AutoTask')||e.action.includes('存储工具'))?'plugins':e.action.includes('文件')?'folder':e.action.includes('下载')?'download':'power'
 return `<div class="activity-row"><span class="mini-icon ${!e.ok?'red':type==='shield'?'mint':''}">${icon(type,15)}</span>
  <span>${esc(labelEvent(e.action))}${e.ok?'':' · 失败'}<small>${esc(e.target||e.user)}</small></span>
  <time title="${esc(date(e.time))}">${ago(e.time)}</time></div>`
}
// A non-modal panel in the desktop layer. Keyboard focus returns to the
// bell on Escape while a click elsewhere can go straight to that control.
let closeNotices
export function showAlerts(){
 if(closeNotices){closeNotices();return}
 closePopup()
 const pane=document.createElement('aside')
 pane.id='notice-center'
 pane.setAttribute('aria-label','系统通知')
 const control=new AbortController(),bell=$('.bell')
 closeNotices=()=>{
  control.abort()
  pane.remove()
  bell?.setAttribute('aria-expanded','false')
  closeNotices=null
 }
 pane.addEventListener('click',e=>{
  const b=e.target.closest('button')
  if(!b)return
  if(b.dataset.act==='read'){
   const id=state.overview?.inbox?.[0]?.id
   if(id)attempt(async()=>{
    await api('notifications',{action:'read',id})
    await sync(true)
   })
   return
  }
  const id=b.dataset.app
  closeNotices()
  if(!id)return
  if(b.dataset.job)return openApp('events',{tab:'maintenance',job:b.dataset.job})
  if(id==='shares')return admin()?openApp('system',{tab:'shares',protocol:b.dataset.tab||'webdav'}):openApp('settings',{tab:'sftp'})
  if(id==='system')return openApp('system',{tab:b.dataset.tab||'patch'})
  if(id==='plugins')return openApp(id,{id:b.dataset.tab})
  if(id==='events')return openApp(id,{tab:admin()&&b.dataset.tab!=='user'?'system':'user'})
  openApp(id,id==='settings'?{tab:b.dataset.tab||'account'}:undefined)
 })
 document.addEventListener('pointerdown',e=>{
  if(!pane.contains(e.target)&&!e.target.closest('[data-do=notices],[data-act=notices]'))closeNotices?.()
 },{capture:true,signal:control.signal})
 document.addEventListener('keydown',e=>{
  if(e.key==='Escape'){closeNotices?.();bell?.focus()}
 },{signal:control.signal})
 document.body.append(pane)
 bell?.setAttribute('aria-expanded','true')
 drawNotices()
}
function drawNotices(){
 const pane=$('#notice-center')
 if(!pane)return
 const {alerts=[],inbox=[],unread=0}=state.overview||{}
 const signature=JSON.stringify([alerts,inbox,unread])
 if(pane.signature===signature){
  pane.querySelectorAll('time[data-time]').forEach(t=>{t.textContent=ago(t.dataset.time)})
  return
 }
 const flow=pane.querySelector('.notice-flow')
 const offset=flow?.scrollTop||0
 pane.signature=signature
 const symbols={file:'folder',download:'download',security:'shield',storage:'disk',service:'services',network:'network',update:'refresh',app:'plugins'}
 const row=(a,recent=false,fresh=false)=>{
  const app=a.app||'events',i=a.level==='red'||a.level==='orange'?'warn':app==='trash'?'trash':symbols[a.category]||'bell'
  return `<button type="button" class="health-row ${fresh?'fresh':''}" data-app="${esc(app)}" data-job="${esc(a.jobId)}" data-tab="${esc(a.tab||(a.category==='network'?'proxy':a.category==='security'&&app==='system'?'access':''))}">
   <span class="mini-icon ${a.level==='red'?'red':a.level==='orange'?'warm':''}">${icon(i,17)}</span>
   <span><strong>${esc(a.title)}</strong><small>${esc(a.detail)}</small></span>
   ${recent?`<time data-time="${esc(a.time)}" title="${esc(date(a.time))}">${ago(a.time)}</time>`:icon('right',15)}</button>`
 }
 const count=alerts.length+unread
 pane.innerHTML=`<header class="line"><h2 class="grow">通知中心 ${count?`<small>${count}</small>`:''}</h2>
  ${unread?action('全部已读','read','','compact flat'):''}${tool('close','关闭通知中心','close')}</header>
  <div class="notice-flow">
   ${alerts.length?`<h3>正在发生</h3>${alerts.map(a=>row(a)).join('')}`:''}
   ${inbox.length?`<h3>最近通知</h3>${inbox.map((a,i)=>row(a,true,i<unread)).join('')}`:''}
   ${!alerts.length&&!inbox.length?empty('暂无新通知','bell','系统和应用的消息会显示在这里。'):''}
  </div>
  <footer class="space-between"><button data-app="events" class="btn compact flat">${icon('log',15)}活动日志</button>
  <button data-app="settings" data-tab="notifications" class="btn compact flat">${icon('settings',15)}推送设置</button></footer>`
 if(offset)pane.querySelector('.notice-flow').scrollTop=offset
}
function drawWidget(data){
 const widget=$('#desktop-widget')
 if(!data||!widget)return
 const name=data.host||'作死Nas'
 if(state.me.systemName!==name||document.title!==name){
  state.me.systemName=name
  document.title=name
  const label=$('.device-label')
  if(label)label.textContent=name
 }
 if(widget.hidden){
  widget.innerHTML=`<button class="widget-live" data-do="connect" aria-label="查看系统概览"></button>
   <button class="widget-pools" data-app="${admin()?'storage':'files'}" aria-label="查看可用存储"></button>`
  widget.hidden=false
 }
 const a=data.activity,volumes=[...(data.volumes||[])].sort((x,y)=>(x.name==='local')-(y.name==='local'))
 const link=(dir,n)=>{const [amount,unit]=rate(n);return `<span>${icon(dir,15)}<b>${amount}</b> ${unit}</span>`}
 const stat=(title,value)=>`<span>${title}<b>${value}</b></span>`
 widget.classList.remove('offline')
 $('.widget-live',widget).innerHTML=`<span class="widget-heading">${icon('activity',17)} 系统状态 <i></i>${icon('right',13)}</span>
 ${a?`<span class="widget-stats">${stat('CPU',fmt(a.cpu,0)+'%')}${stat('内存',fmt(a.memory,0)+'%')}${stat('负载',fmt(a.load,2))}</span>
  <span class="widget-speed">${link('down',a.rx)}${link('up',a.tx)}</span>`:'<small>正在采集系统状态…</small>'}`
 $('.widget-pools',widget).innerHTML=`<span class="widget-heading">${icon('disk',16)} 存储池 <small>${volumes.length}</small>${icon('right',13)}</span>`+
  (volumes.length?volumes.slice(0,2).map(v=>{
    const {used,total,percent}=volumeUsage(v)
    return `<span class="widget-volume"><b>${esc(humanPath('/'+v.name))}</b><small>${used} / ${total}</small><progress value="${percent}" max="100" aria-label="已用容量 ${percent}%"></progress></span>`
   }).join(''):'<small>暂无可用存储</small>')
}

export function drawDashboard(){
 drawNotices()
 const data=state.overview
 drawWidget(data)
 const w=state.windows.get('dashboard')
 const alerts=data?.alerts||[],bell=$('.bell')
 if(bell){
  $('i',bell).hidden=!alerts.length&&!data?.unread
  bell.title='系统通知 · '+alerts.length+' 条告警，'+(data?.unread||0)+' 条未读'
  bell.setAttribute('aria-label',bell.title)
 }
 if(!data||!w||w.closed||w.el.hidden)return
 const spaceScroll=$('.space-list',w.body)?.scrollTop||0
 const focused=document.activeElement
 const key=w.body.contains(focused)?focused.dataset.path||focused.dataset.open:null
 const rows=data.history||[],now=rows.at(-1)
 const volumes=[...data.volumes].sort((a,b)=>(a.name==='local')-(b.name==='local'))
 const [rx,rxUnit]=rate(now?.rx),[tx,txUnit]=rate(now?.tx)
 const title=data.host
 const hasMetrics=!!now
 const severity=alerts[0]?.level==='red'?'red':'orange'
 const status=alerts.length?`<button class="health-trigger" data-act="notices" title="${esc(alerts[0].title)}">${pill(alerts.length+' 条告警',severity)}</button>`:pill('已连接')
 w.html(`<div class="dash">
 <div class="hero"><img src="/device.svg" alt=""><div class="machine">
  <div><strong>${esc(title)}</strong>${status}</div>
  <p>${hasMetrics?esc(data.system)+'<i></i>'+data.cores+' 核处理器':esc(state.me.systemName)+' · 个人空间'}</p>
  <small>${icon('clock',14)}${hasMetrics?'已运行 '+upTime(now.uptime):esc(state.me.user)}</small></div>
  ${hasMetrics?`<div class="gauges">${gauge('CPU',now.cpu,'#3288fa',now.cpu+'%')}${gauge('内存',now.used/now.ram*100,'#20c6ab',bytes(now.used)+' / '+bytes(now.ram))}</div>`:''}
 </div>
 <div class="dash-panels">
  <div class="dash-card capacity"><div class="cap-title"><h2>${icon('storage',19)}存储空间</h2><button class="text" data-act="open" data-open="${admin()?'storage':'files'}">${admin()?'管理':'浏览'}${icon('right',14)}</button></div>
   <div class="space-list">${volumes.map(space).join('')||empty('尚未授权存储卷','disk')}</div>
  </div>
  <div class="dash-card net"><div class="cap-title"><h2>${icon('activity',19)}${hasMetrics?'网络流量':'快捷入口'}</h2>${hasMetrics?'<span class="realtime"><i></i>实时</span>':''}</div>
   ${hasMetrics?`<div class="rates"><span>${icon('down',16)}<b>${rx}</b>${rxUnit}</span><span>${icon('up',16)}<b>${tx}</b>${txUnit}</span></div>${chart(rows)}`:
   `<div class="quick">${action('文件管理','open','folder','','data-open="files"')}${action('个人设置','open','user','','data-open="settings"')}</div>`}
  </div>
 </div>
 <div class="dash-card recent"><div class="cap-title"><h2>${icon('clock',18)}近期活动</h2><button class="text" data-act="open" data-open="events">全部记录${icon('right',14)}</button></div>
 <div>${data.events.slice(0,4).map(eventRow).join('')||empty('暂无活动','clock')}</div>
 </div></div>`)
 const scroll=$('.space-list',w.body)
 if(scroll)scroll.scrollTop=spaceScroll
 if(key)[...w.body.querySelectorAll('button')].find(b=>(b.dataset.path||b.dataset.open)===key)?.focus({preventScroll:true})
}
let pollRunning=false
export async function sync(background=false){
 if(pollRunning)return
 pollRunning=true
 try{
  state.overview=await api('overview',undefined,{background})
  observePins(state.overview.shortcutTag)
  const status=$('#connectivity')
  if(status){status.classList.remove('offline');status.title='已连接 · '+state.overview.host}
  drawDashboard()
 }catch(e){
  if(e.name==='AbortError')return
  const status=$('#connectivity')
  $('#desktop-widget')?.classList.add('offline')
  if(status){status.classList.add('offline');status.title='连接异常'}
  const w=state.windows.get('dashboard')
  if(w&&!w.closed)w.html(empty('暂时无法连接 NAS','wifi',e.message))
  if(!background)throw e
 }finally{pollRunning=false}
}
export async function dashboard(w){
 w.act=(act,b)=>{if(act==='notices')return showAlerts();if(act==='folder')openApp(admin()?'adminfiles':'files',{path:b.dataset.path})}
 w.refresh=()=>sync()
 if(state.overview)drawDashboard()
 else await sync()
}
