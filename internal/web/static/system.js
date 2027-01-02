import {mountList,pageNumber} from './pages.js'
import {pickGranted} from './files.js'
import {prompts,$,demo,api,poolName,poolTitle,hostInfo,hostAction,tile,icon,esc,action,tool,badge,pill,hint,empty,field,check,pre,bytes,date,openApp,notice,attempt,localDownload} from './core.js'
import {sync} from './overview.js'
const {dialog,view}=prompts('plugins')
export {storage} from './storage.js'

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''

const serviceNames={'docker.service':'Docker 容器引擎','ssh.service':'SSH 远程登录','cron.service':'定时任务','libvirtd.service':'虚拟机管理','smartmontools.service':'SMART 硬盘监测','systemd-timesyncd.service':'系统时间同步'}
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
    const running=u.active==='active',present=u.load==='loaded',auto=u.enabled==='enabled',managed=u.name==='docker.service'
    return `<tr data-i="${i}"><td><div class="stack-info"><strong>${esc(serviceNames[u.name]||u.description)}</strong><small>${esc(u.name)}</small></div></td>
    <td data-label="运行状态">${pill(!present?'未安装':running?'运行中':u.active==='failed'?'故障':'未运行',!present?'gray':running?'green':u.active==='failed'?'red':'gray')}</td>
    <td data-label="开机策略">${managed?'随运行库': ['enabled','disabled'].includes(u.enabled)?action(auto?'已启用':'已禁用',auto?'disable':'enable','',auto?'compact tint':'compact'):esc(u.enabled||'—')}</td>
    <td class="actions"><div class="toolbar">${managed?action('管理运行库','docker-library','storage','compact')+(present?tool('log','服务日志','logs'):''):present?action(running?'停止':'启动',running?'stop':'start',running?'stop':'play','compact')+tool('restart','重启','restart')+tool('log','服务日志','logs'):'—'}</div></td></tr>`
   }).join('')}</tbody></table></div></div>`)
 }
 w.act=async(act,b)=>{
  if(act==='docker-library')return openApp('docker',{tab:'library'})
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
const health={unavailable:'目录不可用',waiting:'等待扫描',running:'正在扫描',idle:'就绪',error:'运行异常'}
async function report(id,reload){
 const page=(offset=0,scan='',q='',flag='auto',signal)=>api('report?'+new URLSearchParams({id,view:'page',offset,scan,q,flag}),undefined,{signal})
 const rep=await page(),verify=id==='verify'
 const flagged=v=>['重复','已新增','已变化','已缺失'].includes(v.note)
 const when=rep.comparedTo?date(rep.comparedTo):'首次扫描'
 return view(pluginInfo[id][0]+' · 扫描结果',
  pair([['现有文件',rep.count],['总大小',bytes(rep.bytes)],['需关注',rep.alerts]])+
  `<div class="space-between wrap"><small>${date(rep.time)}${verify?' · 对照基线 '+when:''}</small><div class="toolbar">
   ${action('导出报告','export','download','compact')}
   ${verify&&rep.alerts&&!rep.accepted?action('采纳为新基线','accept','shield','compact'):''}
  </div></div>
  ${rep.accepted?hint('已采纳该次扫描的可读文件作为基线。列表保留采纳前的比较结果。'):''}
  <div class="toolbar report-search"><input class="grow" type="search" maxlength="512" aria-label="筛选路径或摘要" placeholder="筛选路径或 SHA-256"><label class="check"><input type="checkbox" name="flag"><span>只看异常</span></label></div>
  <div class="report-body"></div><div class="space-between wrap report-foot"><small></small><span data-jump hidden></span><div class="toolbar">${action('上一页','prev','','compact')}${action('下一页','next','','compact')}</div></div>`,{
   wide:true,ready(form,dlg){
    const search=$('input[type=search]',form),flag=$('[name=flag]',form),prev=$('[data-act=prev]',form),next=$('[data-act=next]',form)
    let offset=0,timer,ctrl
    function draw(result){
     offset=result.offset
     const items=result.items||[]
     const rows=items.map(v=>`<tr><td class="report-file"><strong>${esc(v.path)}</strong>
       <code>${esc(v.sha256||date(v.modified))}</code>
       ${v.expected?`<code>基线 ${esc(v.expected)}</code>`:''}</td>
      <td>${bytes(v.size)}</td><td>${badge(v.note,flagged(v)?'orange':'green')}</td></tr>`)
     $('.report-body',form).innerHTML=rows.length?`<div class="table-wrap"><table><thead><tr><th>文件与摘要</th><th>大小</th><th>结果</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`:empty('没有符合条件的文件')
     $('.report-foot small',form).textContent=(rows.length?(offset+1)+'–'+(offset+rows.length)+' / ':'')+result.matches+' 项'
     prev.disabled=offset===0
     next.disabled=offset+rows.length>=result.matches
     pageNumber($('.report-foot [data-jump]',form),offset,50,result.matches,load)
     $('.report-body',form).scrollTop=0
    }
    const stop=()=>{clearTimeout(timer);ctrl?.abort()}
    const load=(start,delay=0)=>{
     stop()
     const req=ctrl=new AbortController()
     prev.disabled=next.disabled=true
     $('.report-foot [data-jump]',form).hidden=true
     $('.report-foot small',form).textContent='正在筛选…'
     timer=setTimeout(async()=>{
      try{
       const result=await page(start,rep.scan,search.value,flag.checked?'1':'0',req.signal)
       if(form.isConnected&&!req.signal.aborted)draw(result)
      }catch(e){
       if(!form.isConnected||req.signal.aborted)return
       $('.report-body',form).innerHTML=hint(e.message,'warning')
       $('.report-foot small',form).textContent='请重新打开报告'
      }
     },delay)
    }
    dlg.addEventListener('close',stop,{once:true})
    flag.checked=rep.flagged
    search.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing)e.preventDefault()}
    search.oninput=e=>{if(!e.isComposing)load(0,260)}
    search.oncompositionend=()=>load(0,260)
    flag.onchange=()=>load(0)
    prev.onclick=()=>load(Math.max(0,offset-50))
    next.onclick=()=>load(offset+50)
    draw(rep)
    const exportBtn=$('[data-act=export]',form)
    exportBtn.onclick=()=>attempt(async()=>{
     exportBtn.disabled=true
     try{
      const res=await api('report?'+new URLSearchParams({id,scan:rep.scan}),undefined,{response:true})
      const payload=await res.blob()
      if(form.isConnected)localDownload(id+'-report.json',payload)
     }finally{exportBtn.disabled=false}
    })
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
async function scanScope(w,p,roots,apply){
 let chosen=p.limited?p.subtree:null
 const old=chosen
 const all='全部自有目录'
 const description=x=>x===null?all:x||'原目录已不可用'
 const entries=(path,cursor,q,signal)=>api('plugins?'+new URLSearchParams({view:'folders',path,cursor,q}),undefined,{signal})
 return w.dialog('扫描范围 · '+pluginInfo[p.id][0],
  `<small>点击自有目录，可选它本身或其中一个子目录。只影响当前工具。</small>
   <div class="stack compact scope-pick"><div class="tool-roots"></div></div>
   <div class="space-between wrap"><b>扫描位置</b>${action('全部自有目录','all-roots','folder','compact')}</div><div class="codebox pick-path selectable" data-scope></div>`+
   (p.configured?hint('更换后将清除本工具的报告和扫描计划。'+(p.id==='verify'?'原校验基线也会清除，下次扫描将建立新基线。':'')+'请先导出要保留的报告。个人文件不受影响。','warning')+check('确认更换范围并清除这些记录','review',false,'yes','required'):''),
  {ok:'保存范围',ready(form){
   const current=$('[data-scope]',form)
   function set(value){
    chosen=value;current.textContent=description(chosen)
    const review=$('[name=review]',form)
    if(review)review.checked=false
   }
   set(old)
   const list=$('.tool-roots',form)
   mountList(list,{items:roots,size:6,label:'搜索自有目录或存储池',search:path=>poolName(path.split('/')[1])+' '+path,
    render:(path,i)=>`<button type="button" data-root="${i}">${icon('folder',15)}<bdi>${esc(path)}</bdi></button>`})
   $('[data-act=all-roots]',form).onclick=()=>set(null)
   list.onclick=async e=>{
    const b=e.target.closest('[data-root]')
    if(!b)return
    const root=roots[+b.dataset.root]
    const start=chosen&&(chosen===root||chosen.startsWith(root+'/'))?chosen:root
    const item=await pickGranted(w,root,start,entries,{title:'选择自有扫描目录',foldersOnly:true,need:3,help:'当前目录及其可读的自有子目录将被扫描。'})
    if(item&&form.isConnected)set(item.path)
   }
  },submit:values=>{
   if(chosen===old||chosen==='')throw Error('请选择不同的扫描范围')
   return apply({subtree:chosen||'',reviewed:values.review==='yes'})
  }})
}

function scanProgress(t){
 if(t.status!=='running')return ''
 if(t.files&&t.id!=='index')return `正在检查文件 · ${t.checked||0} / ${t.files}`
 return `正在读取目录 · 已发现 ${t.scanned||0} 项`
}

export async function plugins(w,params={}){
 let list=[],focused='index',signature='',busy=false,seq=0,tag='',roots=[]
 const filter={}
 const send=(p,action,extra={})=>api('plugins',{action,id:p.id,token:p.token,...extra})
 const draw=()=>{
  const p=list.find(r=>r.id===focused)
  if(!p)return
  const [name,glyph,desc]=pluginInfo[p.id],pending=['running','waiting'].includes(p.status),r=p.last
  const canRun=!p.blocked&&p.status!=='unavailable'
  const schedule=p.interval?'每 '+p.interval+' 分钟':'手动'
  const controls=(pending?action('停止本次','stop','stop','danger compact'):canRun?action('立即扫描','run','play','primary compact'):'')+
   (r?action('查看报告','report','list','compact'):'')+
   (!pending&&(p.limited||roots.length)?action('扫描范围','scope','folder','compact'):'')+
   (canRun||p.interval?action('扫描计划','schedule','clock','compact'):'')+
   (pending||!(r||p.interval||p.error&&p.status==='error')?'':tool('trash','清除本工具的个人记录','clear'))
  w.html(`<div class="page storage-tools">
    ${title('存储工具','自动识别各池个人目录和归属本人的目录。只扫描本人能浏览和读取的文件。')}
    ${appTabs(list,p.id)}
    <article class="card stack plugin-card" data-id="${p.id}">
     <div class="space-between wrap"><div class="line">${tile('plugins',40)}<div class="stack-info"><h3>${name}</h3><small>${desc}</small></div></div>
     ${pill(health[p.status],p.status==='error'?'red':pending?'orange':canRun?'green':'gray')}</div>
     <div class="net-row"><span>${p.limited?'仅扫描此处':'自有目录 · '+roots.length}</span><div class="stack compact tool-root-page"><div class="tool-roots"></div></div></div>
     ${p.reportPool?`<div class="net-row"><span>报告存储池</span><b>${esc(poolTitle(p.reportPool))}</b></div>`:''}
     <div class="net-row"><span>扫描计划</span><b>${schedule}${p.next?' · '+date(p.next):''}</b></div>
     ${p.status==='running'?`<small class="scan-progress" role="status">${scanProgress(p)}</small>`:''}
     ${p.error?hint(p.error,'warning'):''}
     ${r?pair([['文件',r.count],['总大小',bytes(r.bytes)],[r.alerts&&!r.accepted?'需关注':'未处理',r.accepted?0:r.alerts]])+
        `<small>上次扫描 · ${date(r.time)}${r.accepted?' · 已采纳基线':''}</small>`:''}
     <div class="toolbar wrap">${controls}</div>
    </article>
    ${p.id==='verify'?hint('首次扫描保存校验基线。后续报告与它比较，只有手动确认才会替换基线。'):''}
    <small>每次最多 5 万个文件和目录、12 MiB 路径记录、30 分钟。${p.id==='index'?'索引只读取文件信息。':'文件内容合计最多 64 GiB。'}数据较多时可在「扫描范围」里选择子目录。</small>
   </div>`)
  const pane=$('.tool-roots',w.body)
  const shown=p.limited?(p.subtree?[p.subtree]:[]):roots
  if(!shown.length)pane.textContent='暂无可扫描的目录'
  else mountList(pane,{items:shown,size:6,label:'搜索自有目录或存储池',state:p.limited?{}:filter,
   search:path=>poolName(path.split('/')[1])+' '+path,
   render:path=>`<button data-act="home" data-path="${esc(path)}" title="${esc(poolName(path.split('/')[1])+' · '+path)}">${icon('folder',15)}<bdi>${esc(path)}</bdi></button>`})
 }
 async function load(force=false){
  const ticket=++seq
  const result=await api('plugins?view=compact&tag='+tag,undefined,{background:true})
  if(ticket!==seq||w.closed)return
  if(result.tag!==tag){roots=result.roots||[];tag=result.tag}
  const raw=tag+JSON.stringify(result.tools.map(({scanned,files,checked,...rest})=>rest))
  if(force||signature!==raw||!$('.plugin-card',w.body)){
   const field=$('.window-list-bar input',w.body),resume=field&&document.activeElement===field,pos=field?.selectionStart
   signature=raw;list=result.tools;draw()
   if(resume){const el=$('.window-list-bar input',w.body);el?.focus({preventScroll:true});el?.setSelectionRange(pos,pos)}
  }else{
   list=result.tools
   const progress=$('.scan-progress',w.body)
   if(progress)progress.textContent=scanProgress(list.find(p=>p.id===focused))
  }
 }
 w.refresh=()=>load(true)
 w.navigate=async({id}={})=>{
  if(Object.hasOwn(pluginInfo,id))focused=id
  await load(true)
 }
 w.act=async(act,b)=>{
  if(busy)return
  if(act==='toolTab'){focused=b.dataset.tool;draw();return}
  const p=list.find(v=>v.id===focused)
  if(!p)return
  if(act==='home')return openApp('files',{path:b.dataset.path})
  if(act==='report')return report(p.id,load)
  busy=true
  try{
   let ok
   if(act==='run'||act==='stop')ok=await send(p,act)
   else if(act==='scope'){
    ok=await scanScope(w,p,roots,change=>send(p,'scope',change))
   }else if(act==='schedule'){
    ok=await w.dialog('扫描计划 · '+pluginInfo[p.id][0],
      field('间隔分钟数','interval',p.interval,'number','min="0" max="10080" required')+
      hint('0 仅手动运行，自动扫描间隔为 5 至 10080 分钟。停止本次任务不影响以后自动运行。'),
      {ok:'保存计划',submit:x=>send(p,'schedule',{interval:Number(x.interval)})})
   }else if(act==='clear'){
    ok=await w.dialog('清除个人扫描记录',hint('仅清除本人的“'+pluginInfo[p.id][0]+'”报告、范围、计划及相关基线。个人文件会保留。','warning')+
      check('确认清除上述记录','review',false,'yes','required'),{danger:true,ok:'清除记录',submit:()=>send(p,'clear',{confirm:'CLEAR'})})
   }
   if(ok)notice(({run:'已加入个人扫描队列',stop:'已停止本次任务',clear:'个人记录已清除',scope:'扫描范围已保存'})[act]||'已保存扫描计划')
  }finally{
   busy=false
   if(!w.closed)await load(true)
  }
 }
 w.repeat(()=>!busy&&!w.layers.length?load():undefined,3500)
 await w.navigate(params)
}
