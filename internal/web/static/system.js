import {prompts,formTabs,formNav,$,$$,state,demo,api,hostInfo,hostAction,icon,tile,esc,action,tool,badge,pill,hint,empty,field,select,check,pre,bytes,date,fmt,ago,openApp,notice,attempt,copyText,defaultDir,join,parent,paths,localDownload} from './core.js'
import {sync} from './overview.js'
import {pathField,bindPaths,picker} from './files.js'
const {dialog,view}=prompts('plugins')
export {storage} from './storage.js'

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''

const serviceNames={'ssh.service':'SSH 远程登录','cron.service':'定时任务','libvirtd.service':'虚拟机管理','smartmontools.service':'SMART 硬盘监测','systemd-timesyncd.service':'系统时间同步'}
const verbs={start:'启动',stop:'停止',enable:'开机启动',disable:'取消自启',restart:'重启',shutdown:'关机',reboot:'重启',destroy:'强制关机',eject:'弹出镜像',delete:'删除'}
export async function services(w){
 const {dialog,view}=w
 let units=[]
 const load=async()=>{
  units=(await hostInfo('services')).services||[]
  w.html(`<div class="page">${title('系统服务','仅显示主机代理允许管理的单元。')}
   ${warningDemo()}${hint('网络共享服务由系统设置中的“共享协议”统一管理。')}
   <div class="table-wrap adapt"><table><thead><tr><th>服务</th><th>运行状态</th><th>开机策略</th><th>控制</th></tr></thead><tbody>
   ${units.map((u,i)=>{
    const running=u.active==='active',present=u.load==='loaded',auto=u.enabled==='enabled'
    return `<tr data-i="${i}"><td><div class="stack-info"><strong>${esc(serviceNames[u.name]||u.description)}</strong><small>${esc(u.name)}</small></div></td>
    <td data-label="运行状态">${pill(!present?'未安装':running?'运行中':u.active==='failed'?'故障':'未运行',!present?'gray':running?'green':u.active==='failed'?'red':'gray')}</td>
    <td data-label="开机策略">${['enabled','disabled'].includes(u.enabled)?action(auto?'已启用':'已禁用',auto?'disable':'enable','',auto?'compact tint':'compact'):esc(u.enabled||'—')}</td>
    <td class="actions"><div class="toolbar">${present?action(running?'停止':'启动',running?'stop':'start',running?'stop':'play','compact')+tool('restart','重启','restart')+tool('log','服务日志','logs'):'—'}</div></td></tr>`
   }).join('')}</tbody></table></div></div>`)
 }
 w.act=async(act,b)=>{
  const unit=units[Number(b.closest('tr').dataset.i)]
  if(act==='logs'){const r=await hostInfo('logs',unit.name);return view(unit.name+' · 最近日志',pre(r.text||'暂无日志'),{wide:true})}
  const warning=['stop','restart','disable'].includes(act)
  const ok=await dialog(verbs[act]+'服务',`<strong>${esc(serviceNames[unit.name]||unit.name)} · ${esc(unit.name)}</strong>`+hint(warning?'该操作可能中断依赖此服务的连接或影响下次开机。':'请确认该服务已有合适的访问控制。','warning'),{
   ok:verbs[act],danger:warning,submit:x=>hostAction({op:'service',name:unit.name,action:act})
  })
  if(ok){notice('服务操作已完成');await load()}
 }
 w.refresh=load
 await load()
}

const pluginInfo={
 index:['文件索引','folders','读取文件名、大小和修改时间，生成清单。','仅浏览元数据'],
 dedup:['重复文件检查','copy','对比非空文件的 SHA-256，标记多余副本。不会自动删除。','浏览与读取'],
 verify:['完整性校验','shield','对照固定基线，持续标记文件新增、变化与缺失。','浏览与读取']
}
const health={disabled:'已停用',waiting:'等待进程',running:'正在扫描',idle:'服务就绪',error:'运行异常'}
async function report(id,reload){
 const rep=await api('report?id='+id)
 const entries=rep.items||[],verify=id==='verify'
 const flagged=v=>['重复','已新增','已变化','已缺失'].includes(v.note)
 const when=rep.comparedTo?date(rep.comparedTo):'首次扫描'
 return view(pluginInfo[id][0]+' · 扫描结果',
  pair([['现有文件',rep.count],['总大小',bytes(rep.bytes)],['需关注',rep.alerts]])+
  `<div class="space-between wrap"><small>${date(rep.time)}${verify?' · 对照基线 '+when:''}</small><div class="toolbar">
   ${action('导出报告','export','download','compact')}
   ${verify&&rep.alerts&&!rep.accepted?action('采纳为新基线','accept','shield','compact'):''}
  </div></div>
  ${rep.accepted?hint('已采纳该次扫描的可读文件作为基线。列表保留采纳前的比较结果。'):''}
  <div class="toolbar report-search"><input class="grow" type="search" aria-label="筛选路径或摘要" placeholder="筛选路径或 SHA-256"><label class="check"><input type="checkbox" name="flag"><span>只看异常</span></label></div>
  <div class="report-body"></div><div class="space-between report-foot"><small></small><div class="toolbar">${action('上一页','prev','','compact')}${action('下一页','next','','compact')}</div></div>`,{
   wide:true,ready(form,dlg){
    const search=$('input[type=search]',form),flag=$('[name=flag]',form),prev=$('[data-act=prev]',form),next=$('[data-act=next]',form)
    let offset=0
    const draw=()=>{
     const q=search.value.trim().toLowerCase()
     const result=entries.filter(v=>(!flag.checked||flagged(v))&&(!q||[v.path,v.sha256,v.expected,v.note].some(x=>x?.toLowerCase().includes(q))))
     const rows=result.slice(offset,offset+50).map(v=>`<tr><td class="report-file"><strong>${esc(v.path)}</strong>
       <code>${esc(v.sha256||date(v.modified))}</code>
       ${v.expected?`<code>基线 ${esc(v.expected)}</code>`:''}</td>
      <td>${bytes(v.size)}</td><td>${badge(v.note,flagged(v)?'orange':'green')}</td></tr>`)
     $('.report-body',form).innerHTML=rows.length?`<div class="table-wrap"><table><thead><tr><th>文件与摘要</th><th>大小</th><th>结果</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`:empty('没有符合条件的文件')
     $('.report-foot small',form).textContent=(rows.length?(offset+1)+'–'+(offset+rows.length)+' / ':'')+result.length+' 项'
     prev.disabled=offset===0
     next.disabled=offset+50>=result.length
    }
    flag.checked=rep.alerts>0
    search.onkeydown=e=>{if(e.key==='Enter')e.preventDefault()}
    search.oninput=flag.onchange=()=>{offset=0;draw()}
    prev.onclick=()=>{offset-=50;draw()}
    next.onclick=()=>{offset+=50;draw()}
    draw()
    $('[data-act=export]',form).onclick=()=>localDownload(id+'-report.json',JSON.stringify(rep,null,2))
    const accept=$('[data-act=accept]',form)
    if(accept)accept.onclick=()=>attempt(async()=>{
      const ok=await dialog('确认变更可信',hint('核对备份后再采纳。本次扫描可读取的 '+rep.count+' 个文件将替换原基线。缺失文件与已排除的文件会从基线中移除。','danger')+
       check('已核对报告中的 '+rep.alerts+' 项变化，确认全部符合预期。','review',false,'yes','required'),{
         danger:true,ok:'采纳新基线',submit:x=>api('plugins',{id,action:'accept',scan:rep.scan})})
      if(ok){dlg.close();notice('已更新完整性基线');await reload();await sync()}
    })
   }
  })
}
function appTabs(rows,selected){
 return `<div class="tabs tool-tabs">${rows.map(p=>`<button type="button" class="${p.id===selected?'active':''}" data-act="toolTab" data-tool="${p.id}" aria-pressed="${p.id===selected}">${pluginInfo[p.id][0]}</button>`).join('')}</div>`
}
const grantPost=(p,action,grant)=>api('plugins',{action,id:p.id,token:p.token,grant})
const grantRow=(name,value)=>`<div class="net-row"><span>${esc(name)}</span><strong class="selectable">${esc(value)}</strong></div>`
function card(p,controls){
 const [name,glyph,desc,rights]=pluginInfo[p.id],g=p.grant
 return `<article class="card stack plugin-card" data-id="${p.id}">
  <div class="line"><span class="mini-icon">${icon(glyph,21)}</span><div class="grow">
   <div class="line wrap"><h3>${name}</h3>${p.installed?pill(health[p.status],p.status==='disabled'?'gray':p.status==='error'?'red':p.status==='waiting'?'orange':'green'):badge('未配置','gray')}</div><p>${desc}</p>
  </div></div>
  <div class="chips">${badge(rights)}${badge('无设备访问','gray')}${badge('无外网','gray')}${g.output?badge('只新增报告','green'):''}</div>
  ${p.installed?grantRow('授权用户',g.user+' · 我的文件')+grantRow('输入目录',g.source)+
   (g.exclude?.length?`<details><summary>排除目录 · ${g.exclude.length}</summary>${g.exclude.map(x=>`<p class="selectable">${esc(x)}</p>`).join('')}</details>`:'')+
   grantRow('新建报告',g.output||'仅控制台')+grantRow('扫描周期',g.interval?g.interval+' 分钟':'启动时扫描一次，之后手动触发'):''}
  ${p.error?hint(p.error,'warning'):''}
  <div class="toolbar wrap">${controls}</div>
 </article>`
}
async function editGrant(w,p,users){
 const g=p.grant,[name,,,permission]=pluginInfo[p.id]
 const choices=Object.fromEntries(users.filter(x=>!x.disabled).map(x=>[x.name,x.name+' · '+x.home]))
 const user=Object.hasOwn(choices,g.user)?g.user:state.me.user
 const home=u=>users.find(x=>x.name===u)?.home||'/'
 const same=g.user===user
 const body=`${formNav({scope:'目录授权',exclude:'排除目录',schedule:'运行设置'})}
 <div class="stack" data-fields="scope">
  ${select('授权用户 · 按“我的文件”计算权限','user',choices,user,'required')}
  ${pathField('输入目录 · '+permission,'source',same?g.source:home(user))}
  ${pathField('报告目录（可选，只允许新建）','output',same?g.output:'','dir',false)}
  ${hint('可选目录随用户切换，管理员的全盘访问权不会传给应用。输出目录须与输入目录分开。')}
 </div>
 <div class="stack" data-fields="exclude">
  <div class="space-between wrap"><strong>跳过以下子目录</strong>${action('选择子目录','exclude-add','plus','compact')}</div>
  <label class="field"><textarea name="exclude" spellcheck="false" rows="5" placeholder="每行一个完整子目录路径，最多 32 项">${esc(same?(g.exclude||[]).join('\n'):'')}</textarea></label>
  ${hint('应用不会收到排除目录及其中的文件。更改输入目录后请重新核对。')}
 </div>
 <div class="stack" data-fields="schedule">
  ${field('运行间隔（分钟）','interval',g.interval||0,'number','min="0" max="10080" required')}
  <small>0 表示启动时扫描一次，之后手动触发。定时扫描间隔为 5 至 10080 分钟。每次最多 5000 项，内容读取最多 64 GiB。</small>
 </div>
 ${check('保存后启用服务','enabled',p.installed?g.enabled:true)}
 ${p.installed?hint('重新授权将清除上次控制台报告'+(p.id==='verify'?'并重建校验基线':'')+'。已保存到目录的报告保留。','warning'):''}`
 return w.dialog('应用权限 · '+name,body,{ok:'保存授权',wide:true,className:'grant-editor',ready:form=>{
  const f=form.elements
  formTabs(form,'scope')
  const directory=key=>{
   const who=f.user.value
   const entries=(path,cursor='')=>api('application-directories?'+new URLSearchParams({user:who,path,cursor}))
   return {entries,title:who+' · 可见目录',need:key==='output'?5:key==='source'&&p.id!=='index'?3:1}
  }
  bindPaths(form,{directory})
  f.user.onchange=()=>{f.source.value=home(f.user.value);f.output.value='';f.exclude.value=''}
  $('[data-act=exclude-add]',form).onclick=()=>attempt(async()=>{
   const path=await picker('dir',f.source.value,directory('exclude'))
   if(!path)return
   const list=f.exclude.value.split('\n').filter(Boolean)
   if(!list.includes(path))list.push(path)
   f.exclude.value=list.join('\n')
  })
 },submit:x=>{
  if(+x.interval>0&&+x.interval<5)throw Error('定时扫描间隔至少 5 分钟')
  const grant={user:x.user,source:x.source,output:x.output,exclude:x.exclude.split('\n').filter(Boolean),enabled:!!x.enabled,interval:Number(x.interval)}
  return grantPost(p,'save',grant)
 }})
}
async function toolPanel(w,params={},permissions=false){
 let list=[],focused='index',seq=0,signature=''
 const draw=()=>{
  if(!list.length)return
  const p=list.find(v=>v.id===focused)||list[0],g=p.grant
  const controls=permissions?
    action(p.installed?'修改授权':'配置权限','save','shield','compact primary')+
     (p.installed?action('撤销授权','remove','trash','danger compact'):'')+action('打开存储工具','tools','plugins','compact'):
    (g.enabled?action('立即运行','run','play','compact primary',p.status==='running'?'disabled':''):'')+
     (p.installed?action(g.enabled?'停用':'启用',g.enabled?'stop':'start','','compact'):'')+
     action('应用权限','access','shield','compact')
  const description=permissions?'按用户授予指定目录的最小权限。停用用户或移除必要授权将中止关联任务。':'各工具在独立的服务账户和系统沙箱内运行。'
  const footer=permissions?
   hint('SMB、NFS、FTP、WebDAV、DLNA 等全局共享在系统设置中单独管理。'):
   `<div class="card space-between wrap"><div class="stack-info"><strong>最近扫描</strong><small>${p.last?date(p.last.time):'暂无当前授权下的报告'}</small></div>
    <div class="toolbar">${p.last?.alerts&&!p.last.accepted?badge(p.last.alerts+' 项需关注','orange'):''}${p.last?action('报告 · '+p.last.count+' 项','report','log','compact'):''}</div></div>`
  w.html(`<div class="page">
   ${title(permissions?'应用权限':'存储工具',description,permissions?action('用户管理','users','users','compact'):'')}
   ${appTabs(list,p.id)}${card(p,controls)}${footer}
  </div>`)
 }
 async function load(force=false){
  const n=++seq,data=await api('plugins',undefined,{background:true})
  if(n!==seq||w.closed)return
  const s=JSON.stringify(data)
  if(!force&&s===signature&&$('.plugin-card',w.body))return
  list=data;signature=s;draw()
 }
 w.refresh=()=>load(true)
 w.navigate=async({id}={})=>{
  if(Object.hasOwn(pluginInfo,id))focused=id
  await load(true)
 }
 w.act=async(act,b)=>{
  if(act==='toolTab'){focused=b.dataset.tool;draw();return}
  if(act==='users')return openApp('policy')
  if(act==='access')return openApp('appaccess',{id:focused})
  if(act==='tools')return openApp('plugins',{id:focused})
  const p=list.find(v=>v.id===focused)
  if(!p)return
  const name=pluginInfo[p.id][0],g=p.grant
  if(act==='report')return report(p.id,load)
  let ok
  if(act==='run')ok=await grantPost(p,'run')
  else if(act==='save'){
   const policy=await api('policy')
   if(w.closed||focused!==p.id)return
   ok=await editGrant(w,p,policy.users)
  }else if(['remove','start','stop'].includes(act)){
   const remove=act==='remove'
   ok=await w.dialog((remove?'撤销授权':act==='start'?'启用':'停用')+' · '+name,
    hint(remove?'将停止任务并移除控制台报告和校验基线。已写入目录的报告会保留。':'授权用户 '+g.user+' · 输入范围 '+g.source,remove?'warning':'info'),
    {danger:remove,ok:'确认',submit:()=>grantPost(p,act)})
  }
  if(ok){
   notice(act==='run'?'任务已提交':'应用设置已生效')
   await load(true)
   const other=state.windows.get(permissions?'plugins':'appaccess')
   if(other&&!other.layers.length)await other.refresh()
  }
 }
 w.repeat(()=>!w.layers.length?load():undefined,4000)
 await w.navigate(params)
}
function plugins(w,params){return toolPanel(w,params)}
function appAccess(w,params){return toolPanel(w,params,true)}

export {plugins,appAccess}
