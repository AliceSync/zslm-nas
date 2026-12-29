import {$,$$,state,demo,api,hostInfo,hostAction,icon,tile,esc,action,tool,badge,pill,hint,empty,field,select,check,dialog,view,pre,bytes,date,fmt,ago,openApp,notice,attempt,copyText,defaultDir,join,parent,paths,localDownload} from './core.js'
import {sync} from './overview.js'
import {pathField,bindPaths,picker} from './files.js'
export {storage} from './storage.js'
import {openVNC} from './console.js'

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const starting=()=>paths().find(v=>v.name==='local')?.path||defaultDir()
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''
const keyValues=rows=>`<dl class="kv">${rows.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`

const serviceNames={'ssh.service':'SSH 远程登录','smbd.service':'SMB 文件共享','nmbd.service':'NetBIOS 名称服务','nfs-server.service':'NFS 共享','cron.service':'定时任务','libvirtd.service':'虚拟机管理','smartmontools.service':'SMART 硬盘监测','systemd-timesyncd.service':'系统时间同步'}
const verbs={start:'启动',stop:'停止',enable:'开机启动',disable:'取消自启',restart:'重启',shutdown:'关机',reboot:'重启',destroy:'强制关机',eject:'弹出镜像',delete:'删除'}
export async function services(w){
 let units=[]
 const load=async()=>{
  units=(await hostInfo('services')).services||[]
  w.html(`<div class="page">${title('系统服务','仅显示主机代理允许管理的单元。')}
   ${warningDemo()}${hint('系统 SMB / NFS 服务有独立的安全策略。作死Nas 应用权限仅适用于文件管理、WebDAV 和插件接口。')}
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

const stages={waiting:'等待中',running:'下载中',cancelled:'已取消',failed:'失败',complete:'校验通过'}
export async function downloads(w,params={}){
 let tasks=[],record=''
 const load=async()=>{
  const data=await api('downloads',undefined,{background:true})
  if(JSON.stringify(data)===record&&$('.page',w.body))return
  tasks=data;record=JSON.stringify(data)
  const n=tasks.filter(t=>['waiting','running'].includes(t.status)).length
  const items=tasks.map((t,i)=>{
   const live=['waiting','running'].includes(t.status)
   const complete=t.status==='complete'
   const percent=complete?100:t.total>0?Math.floor(t.bytes*100/t.total):0
   return `<div class="card stack" data-i="${i}">
    <div class="line"><span class="mini-icon ${complete?'mint':''}">${icon(complete?'circle':'download',21)}</span>
    <div class="stack-info grow"><strong>${esc(t.path.split('/').pop())}</strong><small>${esc(t.user)} · ${esc(t.source)} · ${esc(t.path)}</small></div>${badge(stages[t.status],complete?'green':t.status==='failed'?'red':live?'blue':'gray')}</div>
    ${live?`<progress ${t.total>0?'value="'+percent+'"':''} max="100"></progress>`:''}
    ${t.error?hint(t.error,'warning'):''}
    <div class="space-between wrap"><small>${bytes(t.bytes)} ${t.total>0?'/ '+bytes(t.total):''} · ${date(t.created)} · ${t.connections||1} 路连接 · ${t.proxied?'代理':'直连'}</small><div class="toolbar">
    ${tool('info','查看任务详情','details')}${live?action('取消','cancel','stop','compact'):complete?action('所在目录','folder','folder','compact'):action('重新提交','retry','restart','compact')}</div></div>
   </div>`
  }).join('')
  w.html(`<div class="page">${title('下载中心',`${n} 个进行中 · 最多同时下载 2 项`,action('新建下载','add','plus','primary'))}
   ${demo()?hint('已关闭外网下载。创建离线样本可体验摘要验证和落盘。'):hint('仅接受公网 HTTPS 直链，单文件上限 64 GiB。请独立核对发布方的 SHA-256。')}
   ${items||empty('尚无下载任务','download','下载完成且摘要一致后，文件才会出现在所选目录。')}</div>`)
 }
 async function create(path,old=null){
  const sample=state.overview||{}
  const ok=await dialog('新建下载',
   field('HTTPS 直链','url',demo()?sample.sampleURL:'','url',demo()?'readonly':'placeholder="https://…" required')+
   pathField('保存到','directory',path||starting())+
   field('文件名','file',old?.path.split('/').pop()||(demo()?'校验样本.txt':''),'text','required')+
   field('发布方 SHA-256','sha256',old?.sha256||(demo()?sample.sampleHash:''),'text','required pattern="[A-Fa-f0-9]{64}" maxlength="64" spellcheck="false"')+
   select('最大并发连接数','threads',Object.fromEntries(Array.from({length:8},(_,i)=>[i+1,i+1+' 路'])),String(old?.threads||4))+
   (state.me.managed&&state.me.role==='admin'?check('此次直连，跳过下载代理','direct',false):'')+
   hint(demo()?'样本由程序在本机生成。此演示不会连接公网。':'仅限公网 HTTPS 443，不跟随重定向。服务器不支持分段时使用单连接。管理员可在系统管理中配置下载代理。'),{
    ok:'开始下载',ready:form=>{
     bindPaths(form)
     form.elements.url.onchange=e=>{try{if(!form.elements.file.value)form.elements.file.value=decodeURIComponent(new URL(e.target.value).pathname.split('/').pop())}catch{}}
    },
    submit:x=>api('downloads',{action:'add',url:x.url,path:join(x.directory,x.file),sha256:x.sha256,threads:Number(x.threads),direct:!!x.direct})
   })
  if(ok){notice('下载任务已提交');await load();setTimeout(()=>attempt(load),500)}
 }
 w.act=async(act,b)=>{
  if(act==='add')return create(demo()&&state.me.role==='admin'?'/local/下载':starting())
  const t=tasks[Number(b.closest('[data-i]').dataset.i)]
  if(act==='cancel'){await api('downloads',{action:'cancel',id:t.id});await load()}
  if(act==='details')return view('任务详情',keyValues([['来源主机',t.source],['保存位置',t.path],['预期 SHA-256',t.sha256],['并发连接',String(t.connections||1)+' / '+(t.threads||1)],['连接方式',t.proxied?'使用代理':'直连'],['状态',stages[t.status]],['完成时间',date(t.finished)]]))
  if(act==='folder')return openApp('files',{path:parent(t.path)})
  if(act==='retry')return create(parent(t.path),t)
 }
 w.refresh=load
 w.navigate=({path})=>create(path)
 w.repeat(load,2500)
 await load()
 if(params.path)await create(params.path)
}

const vmStates={running:'运行中','shut off':'已关机',paused:'已暂停',blocked:'阻塞',crashed:'异常',unknown:'身份或服务异常',idle:'空闲'}
export async function virtual(w,params={}){
 let data,stamp=''
 const load=async()=>{
  const d=await hostInfo('vms')
  if(JSON.stringify(d)===stamp&&$('.page',w.body))return
  data=d;stamp=JSON.stringify(d)
  const {vms=[],features}=data
  w.html(`<div class="page">${title('虚拟机',features.kvm?'QEMU / KVM · 硬件加速':'QEMU · 软件模拟',action('安装虚拟机','new','plus','primary',features.libvirt?'':'disabled'))}
   ${!features.libvirt?hint('主机未安装 libvirt 和 QEMU 组件，暂时无法创建虚拟机。','warning'):warningDemo('演示仅模拟电源状态与 ISO 校验。图形安装控制台需在正式主机使用。')}
   ${vms.length?`<div class="grid2">${vms.map((v,i)=>{
    const live=v.state==='running',off=v.state==='shut off',error=v.state==='unknown'
    return `<article class="card stack" data-i="${i}">
     <div class="line">${tile('vm',44)}<div class="stack-info grow"><strong>${esc(v.name)}</strong><small>${esc(v.engine.toUpperCase())} · ${v.network?'默认 NAT':'网络隔离'}</small></div>
      ${pill(vmStates[v.state]||v.state,error?'red':live?'green':'gray')}</div>
     ${pair([['vCPU',v.cpus+' 核'],['内存',v.memory+' MiB'],['磁盘',v.disk+' GiB']])}
     <div class="space-between"><small>${v.iso?'已插入安装镜像':'光驱空置'}</small>
      <div class="toolbar">${tool('info','详情','info')}${v.iso?tool('disk','弹出镜像','eject'):''}</div></div>
     <div class="toolbar">
      ${off?action('启动','start','play','primary compact')+tool('trash','删除虚拟机','delete'):''}
      ${live?action('图形控制台','console','vm','primary compact',demo()?'disabled title="演示环境无真实虚拟机"':'')+action('关机','shutdown','power','compact')+tool('restart','重启','reboot'):''}
      ${!off&&!error?tool('stop','强制关机','destroy'):''}
     </div></article>`
   }).join('')}</div>`:empty('还没有虚拟机','vm','先用文件管理上传已验证来源的安装 ISO，再创建虚拟机。')}
   ${hint('安装时从虚拟光驱引导。启动后打开图形控制台，完成系统安装并弹出镜像。虚拟磁盘独立存放在主机的 libvirt 镜像目录。')}
   </div>`)
 }
 const create=async path=>{
  const done=await dialog('安装虚拟机',
   field('名称','name','','text','required placeholder="debian-lab" pattern="[a-z][a-z0-9_\\-]{0,30}"')+
   pathField('ISO 9660 安装镜像（最大 16 GiB）','path',path||'','iso')+
   field('发布方 SHA-256','sha256','','text','required pattern="[A-Fa-f0-9]{64}" maxlength="64" spellcheck="false"')+
   `<div class="form-grid">${field('vCPU 数量','cpus',2,'number','min="1" max="16" required')}${field('内存 MiB','memory',2048,'number','min="512" max="32768" required')}
   ${field('虚拟磁盘 GiB','disk',32,'number','min="4" max="512" required')}${select('网络','net',{none:'隔离 · 无网卡',nat:'默认 NAT'},'none')}</div>`+
   hint('使用 x86-64、Q35 和 VirtIO 磁盘。创建时将校验镜像并预留磁盘空间，虚拟机目录需能容纳磁盘、ISO 副本和 4 GiB 余量。仅使用来自可信发布方的镜像。','warning'),
   {wide:true,ok:'创建并启动',progress:'校验并安装…',ready:bindPaths,submit:x=>api('install',{path:x.path,vm:{name:x.name,cpus:Number(x.cpus),memory:Number(x.memory),disk:Number(x.disk),network:x.net==='nat',sha256:x.sha256}})})
  if(done){notice('虚拟机已启动');await load()}
 }
 w.act=async(act,b)=>{
  if(act==='new')return create()
  const v=data.vms[Number(b.closest('article').dataset.i)]
  if(act==='console')return openVNC(v.name)
  if(act==='info')return view('虚拟机详情',keyValues([['名称',v.name],['UUID',v.uuid||'演示'],['引擎',v.engine],['ISO SHA-256',v.sha256||'—'],['硬盘','RAW · VirtIO'],['图形接口','本地主机 VNC Unix 套接字']]))
  const del=act==='delete',danger=del||act==='destroy'
  const result=await dialog(verbs[act]+' · '+v.name,
   (del?hint('将永久删除虚拟机定义、系统盘和 ISO 副本，输入 DELETE '+v.name+' 确认。','danger')+field('确认短语','confirm','','text','required'):
   hint(danger?'强制断电可能损坏系统和文件。':'确认要对 '+v.name+' 执行“'+verbs[act]+'”吗？',danger?'warning':'info')),
   {danger,ok:verbs[act],submit:x=>hostAction({op:'vm',name:v.name,action:act,confirm:x.confirm})})
  if(result){notice('请求已提交');await load()}
 }
 w.refresh=load;w.navigate=({path})=>create(path)
 await load()
 if(params.path)await create(params.path)
}
