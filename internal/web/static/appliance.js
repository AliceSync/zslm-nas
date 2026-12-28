import {$,$$,state,demo,api,icon,tile,esc,action,tool,badge,pill,hint,field,select,check,dialog,view,pre,date,openApp,notice,localDownload} from './core.js'

const modes={auto:'每天检查并安装更新',notify:'每天检查，由管理员安装',off:'仅手动检查'}
const tabs={patch:'系统更新',drivers:'驱动与固件',proxy:'网络代理',ssh:'管理员 SSH'}
const stages={queued:'等待执行',running:'正在处理',ok:'已完成',error:'未完成'}
const isBusy=d=>['running','queued'].includes(d.report.status)
const inputKey=value=>field('Ed25519 公钥（可选）','publicKey',value,'text','maxlength="512" placeholder="ssh-ed25519 …" autocomplete="off"')
const title=(text,right='')=>`<div class="space-between wrap"><h2>${esc(text)}</h2><div class="toolbar">${right}</div></div>`
const info=(left,right)=>`<div class="space-between wrap"><span>${esc(left)}</span><strong class="selectable">${esc(right)}</strong></div>`
function patch(d){
 const report=d.report,locked=(!d.trustedSources||isBusy(d))?'disabled':''
 return `<div class="card stack">
  <div class="line"><span class="mini-icon">${icon('shield',23)}</span><div class="grow stack-info"><strong>Debian 13 · trixie</strong><small>${esc(modes[d.settings.mode])} · 定时器${d.timer==='active'?'运行中':'未运行'}</small></div>
  ${action('软件包清单','packages','list','compact')}
  ${action('更新策略','strategy','settings','compact')}</div>
  <div class="line wrap">${d.trustedSources?pill('受管 HTTPS 软件源'):pill('软件源不匹配','red')}${d.rootLocked?pill('已禁止 root 远程登录'):pill('请检查 SSH 策略','red')}${d.reboot?badge('需要重启','warm'):''}</div>
  ${d.reboot?hint('请先安排维护窗口并检查存储阵列。系统不会自动重启。','warning'):''}
  <div class="line wrap">${action('重启系统','reboot','restart','compact',isBusy(d)?'disabled':'')}${action('关闭系统','poweroff','power','compact',isBusy(d)?'disabled':'')}</div>
 </div>
 <div class="card stack">
 ${title('补丁与软件包',action('检查更新','check','refresh','',locked)+action('安装更新','upgrade','download','primary',locked))}
 <div class="line wrap">${report.status?badge(stages[report.status]||report.status,report.status==='error'?'red':'blue'):badge('尚未检查','gray')}<small>${date(report.finished||report.started)}</small></div>
 <p class="selectable">${esc(report.message||'从 Debian 发行版、常规更新和安全更新源获取已签名的软件包索引。')}</p>
 ${isBusy(d)?'<progress></progress>':''}
 ${report.count?`<div class="os-packages">${(report.pending||[]).map(p=>info(p.name,(p.from||'新增')+' → '+p.to)).join('')}</div><small>共 ${report.count} 项，最多显示 200 项</small>`:''}
 </div>
 ${hint('安装当前 Debian 发行版内的更新，包括已安装的内核与驱动。不会跳转到新发行版，也不会自动删除软件包或升级第三方应用。')}`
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
  button('saveInventory').onclick=()=>localDownload('go-nas-packages.json',JSON.stringify(data,null,2))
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
function proxy(d){
 const cfg=d.settings
 return `<div class="card stack">
 ${title('系统代理',action('配置代理','editProxy','edit','primary'))}
 ${info('系统与 APT',cfg.proxy||'直连')}
 ${info('下载中心',cfg.useSystem?'跟随系统':cfg.downloadProxy||'直连')}
 </div>
 <div class="card stack"><h2>生效范围</h2>
 <p>APT 及之后启动、支持代理环境变量的服务与登录会话会使用系统设置。运行中的程序可能需要重启。</p>
 <p>下载任务可以使用独立代理，也可以临时选择直连。HTTPS 下载仍会验证目标域名、证书和文件摘要。</p>
 ${action('打开下载中心','downloads','download')}</div>
 ${hint('下载代理需支持向公网 IP 发起 CONNECT，NAS 本机仍需能解析目标域名。只填写 HTTP 或 HTTPS 地址和端口，不要包含账号、密码、路径或令牌。')}`
}
function account(d){
 return `<div class="card stack">
 <div class="line">${tile('terminal',46)}<div class="stack-info grow"><strong>${esc(d.ssh)}</strong><small>绑定网页管理员 ${esc(state.me.user)}</small></div>${d.activated?pill('已激活'):badge('待激活','warm')}</div>
 ${info('登录地址',`ssh ${d.ssh}@${location.hostname}`)}
 ${!demo()&&d.hostFingerprint?info('主机指纹 · Ed25519',d.hostFingerprint):''}
 ${info('root 远程登录',d.rootLocked?'已禁止':'未能确认禁止')}
 ${info('用户公钥',d.publicKey?'已登记 Ed25519':'未登记')}
 <div class="toolbar wrap">
 ${action(d.activated?'修改系统凭据':'激活系统账户','activate','key','primary',d.rootLocked?'':'disabled')}
 ${action('打开 Web SSH','terminal','terminal','',d.activated?'':'disabled')}</div></div>
 ${!demo()?d.hostFingerprint?hint('首次使用外部 SSH 时，请逐字核对客户端提示的 Ed25519 主机指纹。算法不同或指纹不符时，先停止连接，再从可信控制台核实。'):hint('暂时无法读取 Ed25519 主机公钥，请在可信控制台核对 SSH 主机指纹。','warning'):''}
 ${hint('系统密码与网页登录密码分开保存。使用本机 SSH 或外部 SSH 客户端登录后，可用 sudo -i 或 sudo su 提权。请谨慎授予管理员角色。','warning')}
 <div class="card stack"><h2>其他管理员</h2><p>在用户与权限中指定管理员。对方登录后在这里激活自己的账户。降级、停用或由管理员重置其网页密码时，会停用对应的系统登录。</p>
 ${action('用户与权限','policy','users')}</div>`
}

export async function appliance(w,params={}){
 if(!state.me.managed){w.html(`<div class="page">${hint('这是独立软件包安装。若要由 Go NAS 接管管理员 SSH、系统更新和代理，请使用专用系统安装方式。')}</div>`);return}
 let data,tab=tabs[params.tab]?params.tab:'patch',seq=0
 function draw(){
  if(!data)return
  const panes={patch,drivers,proxy,ssh:account}
  w.html(`<div class="page os-pane">
   <div class="space-between wrap"><div class="tabs">${Object.entries(tabs).map(([id,v])=>`<button class="${tab===id?'active':''}" data-act="tab" data-tab="${id}">${v}</button>`).join('')}</div>${tool('refresh','重新读取','reload')}</div>
   ${demo()?hint('当前为本机演示，设置和安装均不会更改你的操作系统。'):''}
   ${panes[tab](data)}
  </div>`)
 }
 const load=async()=>{const now=++seq,d=await api('system',undefined,{background:true});if(now===seq){data=d;draw()}}
 const apply=d=>{seq++;data=d;draw();notice('系统设置已更新')}
 async function settings(which){
  const cfg=data.settings
  const body={
   strategy:()=>select('更新策略','mode',modes,cfg.mode)+hint('每天按系统本地时间在 03:30 至 04:15 之间执行。选用自动安装时，部分系统服务可能重启。'),
   follow:()=>hint('仅在每天自动安装或手动安装更新时追加选中的包。取消选择不会卸载已安装的驱动。')+`<div class="os-options">${data.drivers.map(v=>check(v.title,'drivers',cfg.drivers?.includes(v.id),v.id)).join('')}</div>`,
   editProxy:()=>field('系统代理','proxy',cfg.proxy,'url','placeholder="http://192.168.1.2:7890"')+
    check('下载中心跟随系统','useSystem',cfg.useSystem)+field('下载专用代理','downloadProxy',cfg.downloadProxy,'url','placeholder="留空表示直连"')+hint('清空地址即可关闭相应代理。请勿填写带有身份凭据的地址。')
  }
  const result=await dialog(({strategy:'更新策略',follow:'自动维护列表',editProxy:'配置代理'})[which],body[which](),{
   pass:true,ok:'保存设置',ready:form=>{
    if(which==='editProxy'){
     const f=form.elements;f.useSystem.onchange=()=>{f.downloadProxy.disabled=f.useSystem.checked};f.useSystem.onchange()
    }
   },
   submit:(x,all)=>{
    const next={...cfg}
    if(which==='strategy')next.mode=x.mode
    if(which==='follow')next.drivers=all.getAll('drivers')
    if(which==='editProxy')Object.assign(next,{proxy:x.proxy,useSystem:!!x.useSystem,downloadProxy:x.downloadProxy||''})
    return api('system',{action:'settings',password:x.password,settings:next})
   }
  })
  if(result)apply(result)
 }
 w.refresh=load
 w.navigate=p=>{if(tabs[p.tab])tab=p.tab;return load()}
 w.act=async(act,b)=>{
  if(act==='tab'){tab=b.dataset.tab;draw();return}
  if(['strategy','follow','editProxy'].includes(act))return settings(act)
  if(['downloads','policy','terminal'].includes(act))return openApp(act)
  if(act==='packages')return packages()
  if(act==='check'){data=await api('system',{action:'check'});seq++;draw();return}
  if(act==='reboot'||act==='poweroff'){
   const title=act==='reboot'?'重启系统':'关闭系统',phrase=act.toUpperCase()
   const ok=await dialog(title,
    hint('所有连接都会断开。请先保存文件，停止下载并关闭虚拟机。系统更新、阵列重建或有写入请求时，系统会拒绝执行。'+(act==='poweroff'?'再次开机可能需要现场按下电源键。':''),'warning')+
    field('请输入 '+phrase,'confirm','','text','required autocomplete="off"'),{
     pass:true,danger:true,ok:title,submit:x=>api('power',{action:act,password:x.password,confirm:x.confirm})
    })
   if(ok){
    if(demo()){notice('演示已完成，未改变主机电源状态');return}
    w.html(`<div class="page">${hint('已请求'+title+'。开机后请重新打开本页登录。')}</div>`)
   }
   return
  }
  if(act==='activate'){
   const d=await dialog('系统登录凭据',
    hint('此账户拥有 sudo 权限。请使用不同于网页登录密码的独立系统密码，清空公钥将撤销原公钥。','warning')+
    field('系统账户','name',data.ssh,'text','readonly')+
    field('独立系统密码','secret','','password','required minlength="12" maxlength="128" placeholder="至少 12 个字符"')+
    field('确认系统密码','again','','password','required')+inputKey(data.publicKey||''),{
     pass:true,ok:'确认设置',submit:x=>{
      if(x.secret!==x.again)throw Error('两次系统密码不一致')
      return api('system',{action:'activate',systemPassword:x.secret,publicKey:x.publicKey,password:x.password})
     }
    })
   if(d)apply(d)
   return
  }
  if(act==='upgrade'||act==='driver'){
   const driver=b.dataset.pkg||'',confirm=driver?'INSTALL':'UPDATE'
   const d=await dialog(driver?'安装或更新 '+driver:'安装系统更新',hint('系统会刷新索引并安装可用的软件包。期间不要切断电源，部分服务可能重新启动。','warning')+
    field('请输入 '+confirm,'confirm','','text','required autocomplete="off"'),{pass:true,ok:'确认安装',submit:x=>api('system',{action:act,password:x.password,driver,confirm:x.confirm})})
   if(d){data=d;seq++;draw();notice('已提交维护任务')}
  }
 }
 w.repeat(()=>data&&isBusy(data)?load():undefined,6000)
 await load()
}
