import {$,$$,state,demo,api,icon,tile,esc,action,tool,badge,pill,hint,field,select,check,dialog,view,pre,date,openApp,notice,localDownload} from './core.js'

import {configurePort} from './ports.js'
import {requestPower} from './reboot.js'
import {networkPage,networkAction} from './network.js'

const modes={auto:'定时检查并安装更新',notify:'定时检查，由管理员安装',off:'仅手动检查'}
const tabs={overview:'概览与电源',patch:'系统更新',software:'软件包',drivers:'驱动与固件',proxy:'代理与 DNS',access:'管理入口',ssh:'管理员 SSH'}
const glyphs={overview:'system',patch:'refresh',software:'list',drivers:'disk',proxy:'wifi',access:'network',ssh:'terminal'}
const stages={queued:'等待执行',running:'正在处理',ok:'已完成',error:'未完成'}
const isBusy=d=>['running','queued'].includes(d.report.status)
const inputKey=value=>field('Ed25519 公钥（可选）','publicKey',value,'text','maxlength="512" placeholder="ssh-ed25519 …" autocomplete="off"')
const title=(text,right='')=>`<div class="space-between wrap"><h2>${esc(text)}</h2><div class="toolbar">${right}</div></div>`
const info=(left,right)=>`<div class="space-between wrap"><span>${esc(left)}</span><strong class="selectable">${esc(right)}</strong></div>`
const weekdays={Mon:'周一',Tue:'周二',Wed:'周三',Thu:'周四',Fri:'周五',Sat:'周六',Sun:'周日'}
const scheduleText=s=>!s?'':(s.days?.length===7?'每天':s.days.map(x=>weekdays[x]).join('、'))+' '+s.at
function releaseCard(r){
 if(!r)return ''
 const tag=r.problem?badge('检查失败','orange'):r.available?pill('发现新版本','blue'):r.latest?pill('无更新'):badge('尚未检查','gray')
 const releaseLink=(url,text)=>`<a class="btn compact" href="${esc(url)}" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">${esc(text)} ↗</a>`
 return `<div class="card stack">
 ${title('作死Nas · v'+r.current,action(r.running?'正在检查…':'检查版本','release','refresh','compact',r.running?'disabled':''))}
 <div class="line wrap">${tag}${r.latest?`<strong>GitHub · v${esc(r.latest)}</strong>`:''}<small>${r.checked?'最近检查 '+date(r.checked):'仅获取公开发行版信息'}</small>
 ${r.url&&!demo()?releaseLink(r.url,r.installerURL===r.url?'发行说明与安装包':'发行说明'):''}</div>
 ${r.available&&r.installer!==r.latest?`<div class="line wrap"><small>最新版本未列出完整安装包与校验清单。</small>${r.installerURL&&!demo()?releaseLink(r.installerURL,'查看 v'+r.installer+' 安装包'):''}</div>`:''}
 ${r.problem?hint(r.problem+(r.verified?'。上次成功检查 '+date(r.verified):''),'warning'):''}
 <small>${demo()?'演示结果，不会发起 GitHub 请求。':'检查 AliceSync/zslm-nas 的稳定版。不会自动下载或替换程序。'}</small></div>`
}
const changes=list=>`<div class="os-packages change-list">${list.map(p=>info(p.name,(p.from||'新增')+' → '+p.to)).join('')}</div>`
function overview(d){
 return `<div class="card stack">
 <div class="line wrap">${tile('system',42)}<div class="grow stack-info"><strong>Debian 13 · trixie</strong><small>主机时间 ${esc(d.clock)}</small></div>${d.reboot?badge('需要重启','warm'):pill('主机在线')}</div>
 ${info('软件源',d.trustedSources?'受管 HTTPS 软件源':'来源不匹配，请核对系统配置')}
 ${info('root 远程登录',d.rootLocked?'已禁止':'请检查 SSH 策略')}
 ${info('定时维护',scheduleText(d.settings.schedule))}
 ${info('系统更新',modes[d.settings.mode])}
 <div class="toolbar wrap">${action('系统更新','tab','refresh','compact','data-tab="patch"')}${action('软件包清单','packages','list','compact')}</div></div>
 <div class="card stack">${title('电源管理')}
 ${hint(d.reboot?'更新后需要重启。请先确认存储状态和备份，再选择维护窗口。':'操作前请保存工作并关闭虚拟机。系统不会因更新自动重启。',d.reboot?'warning':'info')}
 <div class="line wrap">${action('重启系统','reboot','restart','compact',isBusy(d)?'disabled':'')}${action('关闭系统','poweroff','power','compact',isBusy(d)?'disabled':'')}</div>
 </div>`
}
function packageReport(d){
 const report=d.report,p=report.plan,locked=(!d.trustedSources||isBusy(d)||d.trialId)?'disabled':''
 return `<div class="line wrap">${report.status?badge(stages[report.status]||report.status,report.status==='error'?'red':'blue'):badge('尚未检查','gray')}<small>${date(report.finished||report.started)}</small></div>
 <p class="selectable">${esc(report.message||'从 Debian 发行版、常规更新和安全更新源获取已签名的软件包索引。')}</p>
 ${isBusy(d)?'<progress></progress>':''}
 ${p?`<div class="line wrap">${badge('计划变更 '+p.changes.length+' 项','orange')}<small>有效期至 ${date(p.until)}</small>${action('核对安装计划','review','list','primary compact',locked)}</div>`:''}`
}
function software(d){
 const locked=(!d.trustedSources||isBusy(d)||d.trialId)?'disabled':''
 return `<div class="card stack">${title('系统软件包',action('软件包清单','packages','list','compact')+action('安装软件包','newPackage','plus','compact primary',locked))}
 <p>查看已装版本、与初装清单对比，或从 Debian 官方源选择软件包和依赖。</p>
 <div class="toolbar wrap">${action('准备 OpenZFS','zfs','storage','compact',locked)}${action('驱动与固件','tab','disk','compact','data-tab="drivers"')}</div>
 </div><div class="card stack">${title('最近的维护任务')}${packageReport(d)}</div>
 ${hint('系统软件包可以以 root 权限运行。需要限制文件访问的应用请通过应用商店安装。','warning')}`
}
function patch(d,r){
 const report=d.report,locked=(!d.trustedSources||isBusy(d)||d.trialId)?'disabled':''
 const pending=report.pending||[]
 return `<div class="card stack">
 ${title('自动维护',action('更新策略','strategy','settings','compact'))}
 ${info('更新方式',modes[d.settings.mode])}
 ${info('维护时间',scheduleText(d.settings.schedule))}
 <small>定时器${d.timer==='active'?'运行中':'未就绪'} · ${d.settings.schedule?.releases?'定时检查作死Nas 版本':'仅手动检查作死Nas 版本'}</small>
 </div>
 <div class="card stack">
 ${title('Debian 13 · 安全与系统补丁',action('检查更新','check','refresh','compact',locked)+action('全部更新','upgrade','download','compact primary',locked))}
 ${packageReport(d)}
 ${report.count?`${changes(pending)}<div class="space-between wrap"><small>共 ${report.count} 项，最多显示 200 项</small>${pending.some(p=>p.from)?action('选择更新项','selectPackages','check','compact',locked):''}</div>`:''}
 <small>限定 Debian 13 官方源。系统会核对依赖，拒绝卸载其他软件包的计划。</small>
 </div>${releaseCard(r)}`
}
function access(){
 const me=state.me
 return `<div class="card stack">${title('网页管理入口',me.ports?action('端口与证书','ports','settings','compact'):'')}
 ${info('当前连接',location.origin)}${me.transport?info('加密连接',me.transport):''}
 ${hint(me.remote?'中继连接不能变更本地监听端口，请使用局域网地址登录。':'管理入口和文件共享使用独立的访问权限。')}
 </div><div class="card stack">${title('登录与授权')}
 <div class="toolbar wrap">${action('用户与权限','policy','users','compact')}${!me.remote?action('登录防护','defense','shield','compact')+action('远程访问','remote','network','compact'):''}</div></div>`
}
function strategyFields(cfg){
 const s=cfg.schedule
 return select('系统软件包','mode',modes,cfg.mode)+
  field('开始时间（主机本地时间）','at',s.at,'time','required step="60"')+
  `<div class="line wrap">${Object.entries(weekdays).map(([k,v])=>check(v,'days',s.days.includes(k),k)).join('')}</div>`+
  check('在这些时段检查作死Nas 的 GitHub 正式发行版','releases',s.releases)+
  hint('错过维护时间不会在开机时补装。更新可能重启服务，不会自动重启主机。作死Nas 只检查版本。')
}
const zfsPackages='linux-headers-amd64 zfs-dkms zfsutils-linux'
async function packagePreview(d,which){
 const selectExisting=which==='selectPackages'
 const list=d.report.pending?.filter(p=>p.from&&/^[a-z0-9][a-z0-9.+-]{0,157}[a-z0-9+]$/.test(p.name))||[]
 const choose=selectExisting?`<div class="stack change-list">${list.map(p=>check(p.name+' · '+p.from+' → '+p.to,'package',false,p.name)).join('')}</div>`:
  field('Debian 包名（空格或逗号分隔）','names',which==='zfs'?zfsPackages:'','text','required maxlength="4096" placeholder="例如 rsync smartmontools"')+
  `<div class="line wrap">${action('填入 OpenZFS 组件','zfsPreset','storage','compact')}</div>`+
  hint('OpenZFS 需匹配的内核头文件和 DKMS 模块。启用安全启动时还需在本机核对模块签名。安装完成后请确认模块已加载。')
 return dialog(selectExisting?'选择系统更新':'安装系统软件包',choose+
  hint('每次最多 32 个包。先刷新签名索引并预览变更，确认后才会安装。'),{
  wide:true,ok:'生成预览',ready:form=>{
   const zfs=$('[data-act=zfsPreset]',form)
   if(zfs)zfs.onclick=()=>{form.elements.names.value=zfsPackages}
  },submit:(x,fd)=>{
   const names=selectExisting?fd.getAll('package'):x.names.split(/[\s,，]+/).filter(Boolean)
   if(!names.length||names.length>32)throw Error('请选择 1 至 32 个包')
   return api('system',{action:'package-plan',selection:{names,upgrade:selectExisting}})
  }})
}
async function reviewPackage(p){
 if(!p||Date.now()>=Date.parse(p.until))throw Error('计划已过期，请重新预览')
 return dialog('确认软件包变更',info('所选软件包',p.selection.names.join(' · '))+changes(p.changes)+
  hint('将以系统权限安装所列包和依赖，可能启用或重启服务。安装前会重新核对计划。','warning')+
  check('我已核对所有变更','accept',false,'yes','required'),
  {wide:true,ok:'确认安装',submit:()=>api('system',{action:'package-apply',planId:p.id})})
}
async function packages(){
 const data=await api('system?view=packages')
 const status=p=>!data.baseline?'now':!p.initial?'new':!p.version?'removed':p.version===p.initial?'same':'changed'
 const changed=p=>['new','removed','changed'].includes(status(p))
 const count=data.items.filter(p=>p.version).length,diff=data.items.filter(changed).length
 const options={all:'全部',diff:'所有变化',changed:'版本变化',new:'新安装',removed:'已移除'}
 const body=`<div class="stack">
  <div class="space-between wrap"><b class="selectable">内核 ${esc(data.kernel||'未知')}</b>
   <div class="toolbar">${badge('已安装 '+count,'blue')}${data.baseline?badge('变化 '+diff,diff?'warm':'green'):''}${action('导出 JSON','saveInventory','download','compact')}</div>
  </div>
  <small>${data.baseline?'与系统初装时记录的包名和版本比较。版本一致不能证明文件未被修改。':'这台设备没有初装清单，仅显示当前已安装的软件包。'}</small>
  <div class="line wrap"><div class="grow">${field('搜索包名或版本','keyword','','search','placeholder="例如 openssh 或 linux-image" autocomplete="off"')}</div>
  ${data.baseline?select('对比范围','which',options,'all'):''}</div>
  <div class="os-packages inventory-rows selectable" aria-live="polite"></div>
  <div class="space-between"><small class="inventory-total"></small><div class="toolbar">${action('上一页','earlier','','compact')}${action('下一页','later','','compact')}</div></div>
 </div>`
 return view('系统软件包清单',body,{wide:true,ready:form=>{
  const find=sel=>$(sel,form),button=id=>find(`[data-act="${id}"]`)
  let page=0
  const render=()=>{
   const key=form.elements.keyword.value.trim().toLowerCase()
   const which=form.elements.which?.value||'all'
   const rows=data.items.filter(p=>(which==='all'||(which==='diff'?changed(p):status(p)===which))&&[p.name,p.initial,p.version].some(v=>v?.toLowerCase().includes(key)))
   const size=50,pages=Math.max(1,Math.ceil(rows.length/size))
   page=Math.max(0,Math.min(pages-1,page))
   const area=find('.inventory-rows')
   area.innerHTML=rows.slice(page*size,(page+1)*size).map(p=>`<div class="space-between wrap">
    <div class="stack-info grow"><b>${esc(p.name)}</b><small>${esc(status(p)==='changed'?p.initial+' → '+p.version:p.version||p.initial)}</small></div>
    ${changed(p)?badge(options[status(p)],status(p)==='removed'?'red':'blue'):''}</div>`).join('')||'<small>没有匹配的软件包</small>'
   area.scrollTop=0
   find('.inventory-total').textContent=`共 ${rows.length} 项 · ${page+1} / ${pages} 页`
   button('earlier').disabled=!page
   button('later').disabled=page+1>=pages
  }
  const filter=()=>{page=0;render()}
  form.elements.keyword.oninput=filter
  if(form.elements.which)form.elements.which.onchange=filter
  form.elements.keyword.onkeydown=e=>{if(e.key==='Enter')e.preventDefault()}
  button('earlier').onclick=()=>{page--;render()}
  button('later').onclick=()=>{page++;render()}
  button('saveInventory').onclick=()=>localDownload('zslm-nas-packages.json',JSON.stringify(data,null,2))
  render()
 }})
}
function drivers(d){
 const selected=d.settings.drivers||[],locked=(!d.trustedSources||isBusy(d))?'disabled':''
 return `${title('内核、微码和硬件固件',action('自动维护列表','follow','settings','compact'))}
 ${hint('硬件匹配来自 CPU 与 PCI 标识，仅供参考。新固件需明确选择，部分固件使用独立许可。已安装的软件包随系统补丁维护。')}
 <div class="card stack">${[...d.drivers].sort((x,y)=>Number(y.match)-Number(x.match)).map(d=>`<div class="line os-driver">
 <div class="grow stack-info"><strong>${esc(d.title)}</strong><small>${esc(d.id)} · ${esc(d.version||'尚未安装')}</small></div>
 <div class="toolbar">${d.match?badge('可能匹配','green'):''}${selected.includes(d.id)?badge('已选维护'):''}
 ${action(d.version?'更新':'安装','driver','','compact',`data-pkg="${esc(d.id)}" ${locked}`)}</div>
 </div>`).join('')}</div>`
}
function account(d){
 return `<div class="card stack">
 ${state.me.remote?hint('当前使用中继访问。外部 SSH 请使用 NAS 本机地址，不能使用中继域名。'):''}<div class="line">${tile('terminal',46)}<div class="stack-info grow"><strong>${esc(d.ssh)}</strong><small>绑定网页管理员 ${esc(state.me.user)}</small></div>${d.activated?pill('已激活'):badge('待激活','warm')}</div>
 ${state.me.remote?'':info('登录地址',`ssh ${d.ssh}@${location.hostname}`)}
 ${!demo()&&d.hostFingerprint?info('主机指纹 · Ed25519',d.hostFingerprint):''}
 ${info('root 远程登录',d.rootLocked?'已禁止':'未能确认禁止')}
 ${info('密码方式',state.me.separateSSH?'SSH 与 sudo 独立密码':'与网页共用')}
 ${info('用户公钥',d.publicKey?'已登记 Ed25519':'未登记')}
 <div class="toolbar wrap">
 ${d.activated?action('编辑公钥','public-key','key'):''}
 ${action(d.activated?'设置独立密码':'激活系统账户','activate','key','primary',d.rootLocked?'':'disabled')}
 ${action('打开 Web SSH','terminal','terminal','',d.activated?'':'disabled')}</div></div>
 ${!demo()?d.hostFingerprint?hint('首次使用外部 SSH 时，请逐字核对客户端提示的 Ed25519 主机指纹。算法不同或指纹不符时，先停止连接，再从可信控制台核实。'):hint('暂时无法读取 Ed25519 主机公钥，请在可信控制台核对 SSH 主机指纹。','warning'):''}
 ${hint('本机终端自动登录当前管理员。sudo 使用系统密码，默认与网页共用。可在个人设置改密时恢复共用。','warning')}
 <div class="card stack"><h2>其他管理员</h2><p>在用户与权限中指定管理员。首次网页登录自动开通 SSH。降级或停用时撤销系统登录。管理员重置密码后，下次网页登录时重新开通。</p>
 ${action('用户与权限','policy','users')}</div>`
}

export async function appliance(w,params={}){
 let release,data,tab=Object.hasOwn(tabs,params.tab)?params.tab:'overview',seq=0
 function draw(){
  if(!state.me.managed){
   w.html(`<div class="page os-pane">${releaseCard(release)}${hint('当前为独立安装。专用 Debian 13 安装可管理系统更新、SSH 和代理。')}</div>`)
   return
  }
  if(!data)return
  const panes={overview,patch,software,drivers,proxy:networkPage,access,ssh:account}
  w.html(`<div class="split preferences"><aside class="nav">${Object.entries(tabs).map(([id,v])=>`<button class="${tab===id?'active':''}" data-act="tab" data-tab="${id}" aria-pressed="${tab===id}">${icon(glyphs[id],17)}${v}</button>`).join('')}</aside>
   <div class="page os-pane">
   <div class="space-between"><h2>${tabs[tab]}</h2>${tool('refresh','重新读取','reload')}</div>
   ${demo()?hint('当前为本机演示，设置和安装均不会更改你的操作系统。'):''}
   ${panes[tab](data,release)}
  </div></div>`)
 }
 const load=async()=>{
  const now=++seq,[d,r]=await Promise.all([state.me.managed?api('system',undefined,{background:true}):null,api('release',undefined,{background:true})])
  if(now===seq){data=d;release=r;draw()}
 }
 const apply=d=>{seq++;data=d;draw();notice(d.trialId?'请在 120 秒内确认网络设置':'系统设置已更新')}
 async function settings(which){
  const cfg=data.settings
  const body={
   strategy:()=>strategyFields(cfg),
   follow:()=>hint('仅在定时自动安装或手动安装更新时追加选中的包。取消选择不会卸载已安装的驱动。')+`<div class="os-options">${data.drivers.map(v=>check(v.title,'drivers',cfg.drivers?.includes(v.id),v.id)).join('')}</div>`
  }
  const result=await dialog(({strategy:'更新策略',follow:'自动维护列表'})[which],body[which](),{
   ok:'保存设置',submit:(x,all)=>{
    const next={...cfg}
    if(which==='strategy'){
     const days=all.getAll('days')
     if(!days.length)throw Error('请至少选择一天')
     next.mode=x.mode
     next.schedule={days,at:x.at,releases:!!x.releases}
    }
    if(which==='follow')next.drivers=all.getAll('drivers')
    return api('system',{action:'settings',settings:next})
   }
  })
  if(result)apply(result)
 }
 w.refresh=load
 w.navigate=async p=>{
  if(Object.hasOwn(tabs,p.tab))tab=p.tab
  await load()
  if(w.closed||p.preset!=='zfs'||!data)return
  if(!data.trustedSources)return notice('请先核对受管 HTTPS 软件源',true)
  if(isBusy(data)||data.trialId)return notice('请在维护任务或网络试用结束后再安装软件包',true)
  return w.act('zfs')
 }
 w.act=async(act,b)=>{
  if(act==='release'){
   b.disabled=true
   try{release=await api('release',{});seq++;draw();notice(release.problem||'已读取作死Nas 版本信息',!!release.problem)}
   finally{b.disabled=false}
   return
  }
  if(act==='newPackage'||act==='zfs'||act==='selectPackages'||act==='review'){
   const d=act==='review'?await reviewPackage(data.report.plan):await packagePreview(data,act)
   if(d){data=d;seq++;draw();notice(act==='review'?'已提交安装任务':'已提交预览任务')}
   return
  }
  if(act==='tab'){tab=b.dataset.tab;draw();return}
  if(act==='ports')return configurePort()
  if(act==='defense')return openApp('policy',{tab:'protection'})
  if(act==='editProxy'||act.startsWith('network-')||act==='remote')return networkAction(act,data,apply)
  if(['strategy','follow'].includes(act))return settings(act)
  if(['downloads','policy','terminal'].includes(act))return openApp(act)
  if(act==='packages')return packages()
  if(act==='check'){data=await api('system',{action:'check'});seq++;draw();return}
  if(act==='reboot'||act==='poweroff'){
   const title=act==='reboot'?'重启系统':'关闭系统',phrase=act.toUpperCase()
   const ok=await dialog(title,
    hint('所有连接都会断开。请先保存文件，停止下载并关闭虚拟机。系统更新、阵列重建或有写入请求时，系统会拒绝执行。'+(act==='poweroff'?'再次开机可能需要现场按下电源键。':''),'warning')+
    field('请输入 '+phrase,'confirm','','text','required autocomplete="off"'),{
     danger:true,ok:title,submit:x=>requestPower(act,x.confirm)
    })
   if(ok){
    if(demo()){notice('演示已完成，未改变主机电源状态');return}
    if(act==='reboot')return
    w.html(`<div class="page">${hint('已请求'+title+'。开机后请重新打开本页登录。')}</div>`)
   }
   return
  }
  if(act==='public-key'){
   const d=await dialog('SSH 公钥',hint('清空后保存会撤销公钥。不会修改 SSH 密码。')+inputKey(data.publicKey||''),{ok:'保存',submit:x=>api('system',{action:'public-key',publicKey:x.publicKey})})
   if(d)apply(d)
   return
  }
  if(act==='activate'){
   const d=await dialog('系统登录凭据',
    hint('此处只修改 SSH 与 sudo 凭据。清空公钥将撤销原有公钥。','warning')+
    field('系统账户','name',data.ssh,'text','readonly')+
    field('独立系统密码','secret','','password','required minlength="8" maxlength="128" placeholder="至少 8 个字符"')+
    field('确认系统密码','again','','password','required')+inputKey(data.publicKey||''),{
     ok:'确认设置',submit:x=>{
      if(x.secret!==x.again)throw Error('两次系统密码不一致')
      return api('system',{action:'activate',systemPassword:x.secret,publicKey:x.publicKey})
     }
    })
   if(d){state.me=await api('session');apply(d)}
   return
  }
  if(act==='upgrade'||act==='driver'){
   const driver=b.dataset.pkg||'',confirm=driver?'INSTALL':'UPDATE'
   const d=await dialog(driver?'安装或更新 '+driver:'安装系统更新',hint('系统会刷新索引并安装可用的软件包。期间不要切断电源，部分服务可能重新启动。','warning')+
    check('我已核对维护内容','accept',false,'yes','required'),{ok:'确认安装',submit:()=>api('system',{action:act,driver,confirm})})
   if(d){data=d;seq++;draw();notice('已提交维护任务')}
  }
 }
 w.repeat(()=>release?.running||data&&(isBusy(data)||data.trialId&&data.trialUntil*1000<Date.now())?load():undefined,6000)
 await w.navigate(params)
}
