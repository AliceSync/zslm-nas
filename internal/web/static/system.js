import {$,$$,state,demo,api,hostInfo,hostAction,icon,tile,esc,action,tool,badge,pill,hint,empty,field,select,check,dialog,view,pre,bytes,date,fmt,ago,openApp,notice,attempt,copyText,defaultDir,join,parent,paths,localDownload} from './core.js'
import {sync} from './overview.js'
import {pathField,bindPaths,picker} from './files.js'
export {storage} from './storage.js'

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''

const serviceNames={'ssh.service':'SSH 远程登录','cron.service':'定时任务','libvirtd.service':'虚拟机管理','smartmontools.service':'SMART 硬盘监测','systemd-timesyncd.service':'系统时间同步'}
const verbs={start:'启动',stop:'停止',enable:'开机启动',disable:'取消自启',restart:'重启',shutdown:'关机',reboot:'重启',destroy:'强制关机',eject:'弹出镜像',delete:'删除'}
export async function services(w){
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
export async function plugins(w){
 let list=[],json=''
 const load=async()=>{
  const data=await api('plugins',undefined,{background:true})
  if(JSON.stringify(data)===json&&$('.page',w.body))return
  list=data;json=JSON.stringify(data)
  w.html(`<div class="page">${title('内置插件','每个服务使用独立的输入目录、权限和执行周期。',action('拒绝规则','rules','shield'))}
   ${demo()?hint('演示在本机进程内运行相同的授权接口。正式安装使用独立系统账户和 systemd 沙箱。'):hint('插件无法直读磁盘、访问公网或执行自定义命令。报告目录仅允许新建，不能覆盖或删除已有文件。')}
   <div class="stack">${list.map((p,i)=>{
    const [name,glyph,desc,rights]=pluginInfo[p.id]
    const g=p.grant
    return `<article class="card stack plugin-card" data-num="${i}">
     <div class="line"><span class="mini-icon">${icon(glyph,21)}</span>
      <div class="grow"><div class="line wrap"><h3>${name}</h3>${p.installed?pill(health[p.status],p.status==='disabled'?'gray':p.status==='error'?'red':p.status==='waiting'?'orange':'green'):badge('未配置','gray')}</div>
      <p>${desc}</p></div></div>
     <div class="chips">${badge(rights)}${badge('无设备访问','gray')}${badge('无外网','gray')}${g.output?badge('只新增报告','green'):''}</div>
     ${p.installed?`<div class="grant-info"><span>读取 <b>${esc(g.source)}</b></span><span>报告 <b>${esc(g.output||'仅控制台')}</b></span><span>周期 <b>${g.interval?g.interval+' 分钟':'手动'}</b></span></div>`:''}
     ${p.error?hint(p.error,'warning'):''}
     <div class="space-between wrap"><div class="toolbar">${p.last?action(`报告 · ${p.last.count} 项`,'report','log','compact')+`<small>${ago(p.last.time)}</small>${p.last.alerts&&!p.last.accepted?badge(p.last.alerts+' 项需关注','orange'):''}`:'<small>暂无报告</small>'}</div>
     <div class="toolbar">${!p.installed?action('配置并启用','save','plus','compact primary'):
      (g.enabled?action('立即运行','run','play','compact primary',p.status==='running'?'disabled':''):'')+
      action(g.enabled?'停用':'启用',g.enabled?'stop':'start','','compact')+tool('settings','修改授权','save')+tool('trash','移除配置','remove')}</div></div>
    </article>`
   }).join('')}</div></div>`)
 }
 w.act=async(act,b)=>{
  if(act==='rules')return openApp('policy',{tab:'rules'})
  const p=list[Number(b.closest('article').dataset.num)]
  const [name,,,permission]=pluginInfo[p.id],g=p.grant
  const change=grant=>api('plugins',{action:act,id:p.id,grant})
  let ok
  if(act==='report')return report(p.id,load)
  if(act==='run'){ok=await change()}
  else if(act==='save'){
   ok=await dialog('配置 · '+name,
    hint(permission+'。插件不能越过此目录。推荐授权最小范围，子目录可额外设置拒绝规则。')+
    pathField('输入目录', 'source',g.source||defaultDir())+
    pathField('报告目录（可选，只允许新建报告）','output',g.output||'','dir',false)+
    field('运行间隔（分钟）','interval',g.interval||0,'number','min="0" max="10080" required')+
    '<small>0 表示启动时扫描一次，之后手动触发。定时扫描间隔为 5 至 10080 分钟。每次最多 5000 项，内容读取最多 64 GiB。</small>'+
    check('保存后启用服务','enabled',true)+
    (p.installed?hint('修改配置会替换上一次报告和校验基线，已写入存储卷的报告不受影响。','warning'):''),
    {ok:'保存授权',ready:bindPaths,submit:x=>change({source:x.source,output:x.output,enabled:!!x.enabled,interval:Number(x.interval)})})
  }else{
   const remove=act==='remove'
   ok=await dialog((remove?'移除':act==='start'?'启用':'停用')+' · '+name,hint(remove?'将撤销授权并移除控制台报告，已写入文件夹的报告会保留。':'输入范围 '+g.source,remove?'warning':'info'),
    {danger:remove,ok:'确认',submit:x=>change()})
  }
  if(ok){notice(act==='run'?'任务已提交':'配置已生效');await load()}
 }
 w.refresh=load
 w.repeat(load,4000)
 await load()
}
