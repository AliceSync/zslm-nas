import {$,api,icon,openApp,esc,fmt,bytes,date,ago,state,admin,demo,humanPath,action,empty,pill,view} from './core.js'

const pad=n=>String(n).padStart(2,'0')
const upTime=t=>`${Math.floor(t/86400)} 天 ${pad(Math.floor(t%86400/3600))} 小时 ${pad(Math.floor(t%3600/60))} 分`
const rate=n=>n>1048576?[fmt(n/1048576),'MB/s']:n>1024?[fmt(n/1024),'KB/s']:[fmt(n),'B/s']
function gauge(label,percent,color,tip){
  const val=Math.max(0,Math.min(100,Math.round(percent||0)))
  return `<div class="gauge" title="${esc(tip)}"><div><svg viewBox="0 0 80 80" aria-hidden="true">
    <circle cx="40" cy="40" r="33" stroke="#fff" fill="#ffffff6b" stroke-width="7"/>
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
 if(demo()&&v.name==='ocean')return {total:'4 TB',used:'1.68 TB',percent:42}
 if(demo()&&v.name==='local')return {total:'512 GB',used:'86.4 GB',percent:17}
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
 const labels={mkdir:'新建文件夹',copy:'复制',move:'移动或重命名',trash:'移入回收站',restore:'还原',purge:'永久删除',sha256:'校验文件',plan:'预览存储计划',commit:'创建阵列',mount:'挂载存储卷',service:'系统服务',vm:'虚拟机操作',addUser:'新建成员',addGroup:'新建用户组',removeGroup:'移除用户组',updateUser:'调整成员',rule:'设置权限',removeRule:'移除规则',resetPassword:'重置密码',clearMFA:'重置动态口令',revokeApps:'撤销 WebDAV 设备授权',complete:'已完成',failed:'失败',cancelled:'已取消',save:'保存授权',run:'运行',accept:'采纳新基线',start:'启用',stop:'停用',remove:'移除',password:'更改密码',dav:'生成 WebDAV 令牌',revokeDAV:'撤销 WebDAV 令牌',enableMFA:'启用动态口令',disableMFA:'关闭动态口令',signoutOthers:'撤销其他会话'}
 return v&&labels[v]?k+' · '+labels[v]:action
}
function eventRow(e){
 const type=!e.ok?'warn':e.action.includes('登录')?'shield':e.action.includes('插件')?'plugins':e.action.includes('文件')?'folder':e.action.includes('下载')?'download':'power'
 return `<div class="activity-row"><span class="mini-icon ${!e.ok?'red':type==='shield'?'mint':''}">${icon(type,15)}</span>
  <span>${esc(labelEvent(e.action))}${e.ok?'':' · 失败'}<small>${esc(e.target||e.user)}</small></span>
  <time title="${esc(date(e.time))}">${ago(e.time)}</time></div>`
}
export function showAlerts(){
 const rows=state.overview?.alerts||[]
 if(!admin())return openApp('events')
 const list=rows.map((a,i)=>`<button type="button" class="health-row" data-idx="${i}"><span class="mini-icon ${a.level==='red'?'red':''}">${icon('warn',17)}</span><span><strong>${esc(a.title)}</strong><small>${esc(a.detail)}</small></span>${icon('right',16)}</button>`).join('')
 return view('系统通知',`<div class="notices">${list||empty('当前没有系统告警','shield','此处显示存储、系统维护、应用、共享与证书提醒。')}</div>${action('打开活动日志','events','log','flat')}`,{
  ready(form,dlg){
   form.addEventListener('click',e=>{
    const b=e.target.closest('[data-idx],[data-act=events]')
    if(!b)return
    const id=b.dataset.act==='events'?'events':rows[Number(b.dataset.idx)]?.app
    if(id){
     dlg.close()
     const old=state.windows.get(id)
     openApp(id)
     if(old?.refresh)Promise.resolve().then(()=>old.refresh()).catch(()=>{})
    }
   })
  }
 })
}
export function drawDashboard(){
 const data=state.overview
 const w=state.windows.get('dashboard')
 const alerts=data?.alerts||[],bell=$('.bell')
 if(bell){
  $('i',bell).hidden=!alerts.length
  bell.title=admin()?'系统通知 · '+alerts.length+' 条告警':'活动日志'
  bell.setAttribute('aria-label',bell.title)
 }
 if(!data||!w||w.closed||w.el.hidden)return
 const spaceScroll=$('.space-list',w.body)?.scrollTop||0
 const focused=document.activeElement
 const key=w.body.contains(focused)?focused.dataset.path||focused.dataset.open:null
 const rows=data.history||[],now=rows.at(-1)
 const volumes=[...data.volumes].sort((a,b)=>(a.name==='local')-(b.name==='local'))
 const [rx,rxUnit]=rate(now?.rx),[tx,txUnit]=rate(now?.tx)
 const title=demo()?'晴海 NAS':data.host
 const hasMetrics=!!now
 const severity=alerts[0]?.level==='red'?'red':'orange'
 const status=alerts.length?`<button class="health-trigger" data-act="notices" title="${esc(alerts[0].title)}">${pill(alerts.length+' 条告警',severity)}</button>`:pill('已连接')
 w.html(`<div class="dash">
 <div class="hero"><img src="/device.svg" alt=""><div class="machine">
  <div><strong>${esc(title)}</strong>${status}</div>
  <p>${hasMetrics?esc(data.system)+'<i></i>'+data.cores+' 核处理器':'Go NAS · 个人空间'}</p>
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
  const status=$('#connectivity')
  if(status){status.classList.remove('offline');status.title='已连接 · '+state.overview.host}
  drawDashboard()
 }catch(e){
  if(e.name==='AbortError')return
  const status=$('#connectivity')
  if(status){status.classList.add('offline');status.title='连接异常'}
  const w=state.windows.get('dashboard')
  if(w&&!w.closed)w.html(empty('暂时无法连接 NAS','wifi',e.message))
  if(!background)throw e
 }finally{pollRunning=false}
}
export async function dashboard(w){
 w.act=(act,b)=>{if(act==='notices')return showAlerts();if(act==='folder')openApp('files',{path:b.dataset.path})}
 w.refresh=()=>sync()
 if(state.overview)drawDashboard()
 else await sync()
}
