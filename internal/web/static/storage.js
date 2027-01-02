import {recoveryButton,recoveryView} from './recovery.js'
import {placementView} from './placement.js'
import {installFeature} from './feature-packages.js'
import {prompts,$,api,serverNow,state,demo,hostInfo,hostAction,icon,tile,esc,action,tool,badge,pill,hint,empty,field,select,check,pre,bytes,date,openApp,notice,paths,poolTitle} from './core.js'
import {sync,volumeUsage} from './overview.js'
import {memberInfo} from './storage-members.js'
const {dialog,view}=prompts('storage')

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''
const keyValues=rows=>`<dl class="kv">${rows.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`

const raidLevels={'0':'RAID 0 · Stripe','1':'RAID 1 · Mirror','4':'RAID 4 · 独立校验','5':'RAID 5 · 单校验','6':'RAID 6 · 双校验','10':'RAID 10 · Mirror + Stripe'}
const zfsLevels={zfs:'ZFS · 单盘','zfs-stripe':'ZFS · Stripe','zfs-mirror':'ZFS · Mirror','zfs-raidz3':'ZFS · RAIDZ3','zfs-raidz1':'ZFS · RAIDZ1','zfs-raidz2':'ZFS · RAIDZ2'}
const levelName=level=>raidLevels[level]||zfsLevels[level]||(level==='single'?'单盘':'暂不可用')
function zfsSetup(f){
 if(f.zfs)return hint('OpenZFS 已就绪。支持单盘、Mirror、Stripe 和一至三重校验的 RAIDZ。')
 if(f.zfsBlocked)return hint('ZFS 自动导入保护异常。请先按恢复指南检查 systemd 的导入和挂载配置。','warning')
 if(f.zfsTools&&!f.zfsModule)return hint('已安装 OpenZFS 工具，当前内核未加载模块。请核对内核头文件、DKMS 结果和安全启动签名。','warning')+
   `<div class="toolbar wrap">${action('查看加载日志','zfsJournal','log','compact')}${state.me.managed?action('维护记录','zfsHistory','list','compact')+action('检查并安装组件','prepareZFS','storage','compact'):''}</div>`
 return title('OpenZFS · 可选','安装后可新建 ZFS 单盘、Mirror、Stripe 或 RAIDZ 存储池。',state.me.managed?action('准备 OpenZFS','prepareZFS','storage','compact'):'')
}
const stripe=['无冗余','数据分散到各盘，可并行读写。任意一块成员盘损坏都可能导致整个存储池的数据丢失。']
const mirror=[null,'每盘保存完整副本，并发读取可分摊，写入需同步到所有成员。']
const advice={
 single:['无冗余','读写由单盘决定，适合有独立备份的非关键数据。'],
 zfs:['无冗余','校验和可检测损坏，缺少可用副本时无法自动恢复数据。'],
 '0':stripe,'zfs-stripe':stripe,'4':['任意 1 盘','数据分布于多个盘，独立校验盘易成为频繁小块写入的瓶颈。'],
 '1':mirror,'zfs-mirror':mirror,'10':['任意 1 盘','可并行读写。多盘故障时，若同一份数据的全部副本都丢失，将无法恢复。'],
 '5':['任意 1 盘','顺序读取可并行，小块随机写入有单校验开销。'],
 '6':['任意 2 盘','顺序读取可并行，双校验增加写入开销。'],
 'zfs-raidz1':['任意 1 盘','单校验，适合大块顺序访问。小块随机写入受单个 RAIDZ 组限制。'],
 'zfs-raidz2':['任意 2 盘','双校验，偏重冗余与顺序访问。小块写入开销较大。'],
 'zfs-raidz3':['任意 3 盘','三重校验，可用容量和小块写入效率较低。']
}
const formatName=v=>v.filesystem==='xfs'?'XFS':v.level?.startsWith('zfs')?'ZFS':'ext4'
const poolType=v=>levelName(v.level)+(v.level?.startsWith('zfs')?'':' · '+formatName(v))
function repairGuide(level,n,size){
 if(!level||!advice[level])return ''
 const loss=advice[level][0]||`任意 ${n-1} 盘`
 if(loss==='无冗余')return '容错 0 盘。成员损坏后无法用冗余重建，请从独立备份恢复。'
 const mirror=['1','zfs-mirror','10'].includes(level)
 const work=mirror?'镜像复制，主要受读写带宽限制':'需读取其余成员并重算校验，负载较高'
 const seconds=size/(100*1024**2)
 const time=seconds>=3600?(seconds/3600).toFixed(1)+' 小时':seconds>=60?Math.ceil(seconds/60)+' 分钟':Math.ceil(seconds)+' 秒'
 const estimate=level.startsWith('zfs')?'ZFS 按已分配块和损坏范围重建。':'MD 通常重建整个成员。'
 const cost=seconds>0?`以 100 MiB/s 处理一块盘的容量约需 ${time}，不含后续校验。`:''
 const multiple=level==='10'?'多盘容错取决于副本分布。':''
 const manual=loss==='任意 1 盘'&&level!=='10'?'':'网页换盘须能确认唯一故障位置。'
 return `容错 ${loss}。${multiple}${work}。${estimate}${cost}${manual}`
}
function layoutOptions(form,pick,layouts,features){
 const choices=$('[data-layouts]',form),foot=$('.raid-label',form),go=$('[type=submit]',form)
 const load=()=>{
  const fd=new FormData(form),names=fd.getAll('disks'),selected=pick.filter(d=>names.includes(d.name)),n=selected.length
  const first=selected[0]
  $('[data-count]',form).textContent=`已选 ${n} / ${pick.length} 块`
  const same=selected.every(d=>d.size===first.size&&d.sector===first.sector)
  const unique=selected.every((d,i)=>selected.slice(i+1).every(x=>(!d.serial||x.serial!==d.serial)&&(!d.wwn||x.wwn!==d.wwn)))
  const options=same&&unique&&n<=16?(layouts[n]||[]).filter(v=>!selected.some(d=>d.dataPartition)||v.level==='single'):[]
  const reason=!n?'先勾选成员磁盘，系统将列出可使用的存储类型。':n>16?'最多可选择 16 块磁盘。':!same?'所选磁盘的容量和逻辑扇区必须一致。':!unique?'存在重复的序列号或 WWN，请核对设备。':'当前磁盘数没有可用布局。预留数据分区须单独使用，其他磁盘请检查数量与组件。'
  choices.innerHTML=options.map(({level,data})=>{
   const loss=advice[level][0]||`任意 ${n-1} 盘`,ratio=Math.round(data/n*100)
   return `<label class="layout-card"><input type="radio" required name="level" value="${esc(level)}">
    <span><b>${esc(levelName(level))}</b><strong>${bytes(first.size*data)} · ${ratio}%</strong>
    <span class="layout-bar"><i style="width:${ratio}%"></i></span>
    <small>容错 · ${esc(loss)}</small></span></label>`
  }).join('')
  const radios=[...choices.querySelectorAll('input')]
  const prev=radios.find(r=>r.value===fd.get('level'))
  if(options.length)(prev||radios[0]).checked=true
  const describe=()=>{
   const level=radios.find(r=>r.checked)?.value
   const zfs=level?.startsWith('zfs')
   const fs=form.elements.filesystem
   fs.disabled=!level||zfs
   fs.closest('[data-fs-options]').hidden=!level||!!zfs
   const short=!zfs&&fs.value==='xfs'
   form.elements.poolId.maxLength=short?12:15
   $('[data-id-tip]',form).textContent='小写字母开头，可含数字和下划线。'+(short?'XFS 最长 12 位。':'最长 15 位。')+'创建后路径固定。'
   $('[data-format-note]',form).textContent=!level?'':zfs?'使用 ZFS 原生文件系统。':short?'XFS 适合大文件与并发读写，不支持缩小。':'ext4 是默认格式，适合通用文件存储。'+(features.xfs?'':' 可在存储管理安装 XFS 工具。')
   $('[data-explain]',form).textContent=level?advice[level][1]+(level==='10'?' 使用 Linux MD 的两副本 near 布局。':''):''
   $('[data-rebuild]',form).textContent=level?repairGuide(level,n,first.size):''
  }
  choices.onchange=describe
  form.elements.filesystem.onchange=describe
  describe()
  go.disabled=!options.length
  $('[data-volume-field]',form).hidden=!options.length
  form.elements.namedItem('name').disabled=!options.length
  foot.textContent=options.length?'容量按 1024 进位估算，未扣除元数据、对齐和保留空间。实际速度取决于负载、磁盘和控制器。':reason
 }
 form.onchange=ev=>{if(ev.target.name==='disks')load()}
 load()
}
async function createPool({disks=[],layouts={},features={}},reload,selected=[]){
 const pick=disks.filter(d=>!d.blocked)
 if(!pick.length)return view('可用磁盘不足',hint('可先扫描已有池保留数据，或在离线池中选择「格式化与复用」。未登记的闲置盘可在「物理磁盘」中复用。','warning'))
 const plan=await dialog('新建存储池',`<div class="stack compact">
  <div class="space-between"><h3>1　选择成员磁盘</h3><small data-count></small></div>
  <div class="checklist">${pick.map(d=>check(`${d.name} · ${bytes(d.size)} · ${d.serial||d.wwn}${d.reusable?" · 复用已释放盘":""}`,'disks',selected.includes(d.name),d.name)).join('')}</div>
  <h3>2　选择存储类型</h3>
  <div data-layouts class="layout-grid"></div>
  <div data-explain aria-live="polite"></div>
  <small data-rebuild></small>
  <div data-fs-options hidden>${select('文件系统','filesystem',features.xfs?{ext4:'ext4 · 通用',xfs:'XFS · 大文件与并发'}:{ext4:'ext4 · 通用'},'ext4')}</div>
  <small data-format-note></small>
  <small class="raid-label" role="status"></small>
  <div data-volume-field hidden class="stack compact">${field('3　显示名称','name','','text','disabled placeholder="例如 家庭相册" required maxlength="40"')}
   <details><summary>自定义内部标识（可选）</summary>
    ${field('固定路径标识','poolId','','text','placeholder="自动生成" maxlength="15" pattern="[a-z][a-z0-9_]{0,14}"')}
    <small data-id-tip></small>
   </details></div>
  </div>${hint('多盘要求容量、逻辑扇区一致。预览会再次核对签名、占用和设备身份，不会写入磁盘。')}`,{
  wide:true,ok:'检查并预览',progress:'检查设备…',ready:form=>layoutOptions(form,pick,layouts,features),submit:async(x,fd)=>{
   const disks=fd.getAll('disks')
   if(!layouts[disks.length]?.some(l=>l.level===x.level))throw Error('请先选择磁盘和可用布局')
   const displayName=x.name.trim()
   if(!displayName)throw Error('请填写显示名称')
   const filesystem=x.level.startsWith('zfs')?'zfs':x.filesystem
   if(filesystem==='xfs'&&x.poolId?.trim().length>12)throw Error('XFS 的内部标识最长 12 位，留空可自动生成')
   const name=x.poolId?.trim()||((filesystem!=='xfs'||displayName.length<=12)&&/^[a-z][a-z0-9_]{0,14}$/.test(displayName)&&!/^(local|md[0-9]+)$/.test(displayName)?displayName:'')
   const res=await hostAction({op:'plan',level:x.level,filesystem,displayName,name,disks})
   for(const d of res.plan.disks){
    const original=pick.find(v=>v.name===d.name)
    if(!original||['serial','wwn','device','sequence','size','sector'].some(k=>original[k]!==d[k]))throw Error('磁盘身份已变化，请关闭窗口并刷新')
   }
   return res.plan
  }
 })
 if(!plan)return
 const result=await dialog(demo()?'确认创建演示卷':'确认清除磁盘并创建存储池',
  warningDemo('本页只修改模拟磁盘与临时文件夹。')+
  hint((plan.disks.some(d=>d.dataPartition)?'将格式化所选预留数据分区。':'此操作将改写所选整盘。')+'请核对设备序列号并确认独立备份可恢复。','danger')+
  pair([['显示名称',plan.displayName||plan.name],['路径标识',plan.name],['存储类型',poolType(plan)],['理论容量',bytes(plan.capacity)]])+
  `<div class="stack compact">${plan.disks.map(v=>`<div class="card inset selectable"><strong>${esc(v.name)}${v.model?" · "+esc(v.model):""}</strong><p>SN ${esc(v.serial||'—')} · WWN ${esc(v.wwn||'—')} · ${bytes(v.size)}</p></div>`).join('')}</div>
   <p>预览有效期为两分钟。提交后请勿断电。</p>`+
  check('已核对全部成员及备份，理解存储池无法代替备份。','accept',false,'yes','required'),
  {wide:true,danger:true,pass:true,ok:demo()?'创建演示卷':'清除并创建',progress:'正在创建…',submit:async x=>{
   if(serverNow()>Date.parse(plan.expires))throw Error('预览已过期，请关闭窗口重新预览')
   return hostAction({op:'commit',confirm:plan.phrase,token:plan.token},x.password)
  }})
 if(result){notice('已创建存储池');await sync();await reload()}
}

async function discoverPools(reload){
 const {found=[]}=await hostAction({op:'discover'})
 if(!found.length)return view('扫描已有存储池',hint('没有检测到可接管的卷。请核对原始成员、供电、MD 组装状态和 OpenZFS 模块。扫描不会创建或格式化磁盘。'))
 const choices=found.filter(f=>f.token)
 const body=hint('只接管已有作死Nas 数据目录。接管后会挂载并开放给管理员，原文件保留。请先核对成员和备份。')+
  found.map(v=>`<article class="card stack">${keyValues([['原卷',v.name||v.device],['布局',v.level==='zfs-auto'?'ZFS · 接管时核实拓扑':poolType(v)],['存储池标识',v.uuid||v.fsid],...v.disks.map(d=>[d.name,`${d.serial||d.wwn} · ${bytes(d.size)}`])])}${v.issue?hint(v.issue,'warning'):''}</article>`).join('')
 if(!choices.length)return view('已有存储池 · 需要检查',body)
 const ok=await dialog('接管已有存储池',body+select('选择存储池','token',Object.fromEntries(choices.map(f=>[f.token,f.name+' · '+f.device])))+
  check('我已核对成员盘和备份，授权系统读写此卷。','agree',false,'yes','required'),{ok:'接管并挂载',wide:true,progress:'核对身份…',submit:x=>{
   const v=choices.find(f=>f.token===x.token)
   if(!v)throw Error('请重新扫描')
   return hostAction({op:'adopt',name:v.name,token:v.token})
  }})
 if(ok){await sync();await reload();notice('存储池已接管并挂载')}
}
async function detachPool(name,force,reload){
 let request={op:'unmount',name}
 if(force){
  const ok=await dialog('检查强制卸载 · '+name,hint('将中止此池正在进行的网页传输、复制和预览，并丢弃尚未完成的上传分块。存储工具、共享、虚拟机或外部进程仍占用时，系统会拒绝卸载。','warning'),{ok:'检查占用并继续',danger:true})
  if(!ok)return
  const {plan,text}=await hostAction({op:'force-unmount-plan',name})
  request={op:'force-unmount',name,token:plan.token,confirm:plan.phrase}
  const result=await dialog('再次确认强制卸载 · '+name,
   hint(text+' 此池所有用户的未完成分块都会丢弃。即使最终被内核阻止卸载，已中止的传输也无法恢复。','danger')+
   `<p>请在两分钟内输入 <strong class="mono selectable">${esc(plan.phrase)}</strong></p>`+
   field('确认短语','confirm','','text','required autocomplete="off"')+
   check('确认中止传输并丢弃未完成的上传','agree',false,'yes','required'),
   {ok:'中止传输并卸载',danger:true,progress:'正在等待传输退出…',submit:x=>{
    if(x.confirm!==plan.phrase)throw Error('确认短语不匹配')
    return hostAction(request)
   }})
  if(!result)return
 }else{
  const ok=await dialog('卸载存储池 · '+name,hint('保留所有数据和权限设置，暂停访问直到手动挂载。请先关闭该池中的文件和服务，并在同步状态完成或取消上传。'),{ok:'卸载',submit:()=>hostAction(request)})
  if(!ok)return
 }
 await sync();await reload();notice('存储池已卸载')
}
async function reclaimPool(name,inventory,reload,single){
 const pool=inventory.volumes?.find(p=>p.name===name)
 const rows=pool?memberInfo(pool,inventory.arrays,inventory.members).rows:[]
 const picks=(inventory.disks||[]).filter(d=>pool?rows.some(r=>r.current===d.name):d.resettable)
 if(!picks.length)throw Error('没有能核对原始硬件标识的离线盘')
 const result=await dialog(name?'格式化与复用 · '+name:'复用闲置磁盘',
  warningDemo()+hint(name?'原池的登记将撤销，不需要挂载或修复。即使只清理部分成员也可能丢失整池数据。未选磁盘不写入，缺失成员不会被替换。':'请先检查备份。未登记的阵列需要选择全部当前成员。','danger')+
  `<div class="checklist">${picks.map(d=>check(d.name+' · '+bytes(d.size)+' · '+(d.serial||d.wwn)+' · '+(d.fstype||'待检查'),'disks',single===d.name,d.name)).join('')}</div>`+
  (rows.some(r=>!r.current)?hint('有离线或身份异常的成员，无法选择。','warning'):'')+
  check('释放后继续创建新池，单盘可选 ext4 或 ZFS 格式化','create',true)+
  hint('第一步只检查占用和签名。确认清理后可在新建存储池时选择文件系统。清理签名不能安全擦除旧数据。'),
  {ok:'检查磁盘',progress:'核验身份与占用…',submit:async(x,fd)=>{
   const disks=fd.getAll('disks')
   if(!disks.length)throw Error('请至少选择一块盘')
   const {plan}=await hostAction({op:'reclaim-plan',name,disks})
   for(const d of plan.disks){
    const original=picks.find(v=>v.name===d.name)
    if(!original||['serial','wwn','device','sequence','size','sector'].some(k=>original[k]!==d[k]))throw Error('磁盘已变化，请重新扫描')
   }
   return {plan,disks,create:fd.has('create')}
  }})
 if(!result)return
 const {plan,disks,create}=result
 const ok=await dialog('确认清理所选磁盘',
  hint('文件系统、阵列或 ZFS 签名将被移除。原池可能无法再恢复。','danger')+
  keyValues(plan.disks.map(d=>[d.name,bytes(d.size)+' · '+(d.serial||d.wwn)+' · '+(d.fstype||poolType(plan))]))+
  check('已核对序列号，备份可用，确认放弃原有数据。','accept',false,'yes','required'),
  {danger:true,pass:true,ok:'清理签名并释放',progress:'正在释放磁盘…',submit:x=>{
   return hostAction({op:'reclaim',name,disks,token:plan.token,confirm:plan.phrase},x.password)
  }})
 if(!ok)return
 await sync();await reload();notice('已释放所选磁盘')
 if(create){
  const now=await hostInfo('inventory')
  const same=plan.disks.every(d=>now.disks.some(c=>d.name===c.name&&d.sequence===c.sequence&&sameDisk(d,c)&&c.reusable&&!c.blocked))
  if(!same)throw Error('已完成清理，磁盘清单或健康状态发生变化。请重新扫描后选择')
  return createPool(now,reload,disks)
 }
}
async function removePool(name,reload,destroy=false){
 const {plan}=await hostAction({op:destroy?'destroy-plan':'delete-plan',name})
 const result=await dialog((destroy?'永久销毁存储池及文件 · ':'删除空存储池 · ')+name,
  warningDemo()+
  (destroy?hint('将永久销毁此池的全部文件，包括未清空的回收站。此操作不可撤销。','danger'):'')+
  hint('此操作会卸载存储池并销毁文件系统或池标识。无法从界面撤销，也不能安全擦除旧数据。请先确认独立备份可用。','danger')+
  keyValues([['存储类型',poolType(plan)],...plan.disks.map(d=>[d.name,d.serial||d.wwn])])+
  check(destroy?'我已备份所有文件，确认永久销毁所列磁盘中的存储池。':'我已确认存储池为空，且成员盘与操作目标一致。','accept',false,'yes','required'),
  {danger:true,pass:true,ok:destroy?'永久销毁':'删除空池',progress:'正在删除…',submit:x=>{
   return hostAction({op:destroy?'destroy':'delete',name,token:plan.token,confirm:plan.phrase},x.password)
  }})
 if(result){notice('已删除存储池');await sync();await reload()}
}
function syncProgress(a){
 const label=({resync:'同步',recover:'重建',check:'检查',repair:'修复',reshape:'重排'})[a.sync]||'阵列操作'
 const m=/^(\d+)\s*\/\s*(\d+)$/.exec(a.progress||'')
 if(!m||Number(m[2])<=0)return hint(label+'中，等待内核报告进度。')
 const pct=Math.min(100,100*Number(m[1])/Number(m[2])).toFixed(1)
 return `<div><div class="space-between"><small>正在${label}</small><b>${pct}%</b></div><div class="meter"><i style="width:${pct}%"></i></div></div>`
}
function poolMembers(rows,{disks=[],health}){
 if(!rows.length)return ''
 const member=(row,i)=>{
  const id=disks.findIndex(d=>row.current&&d.name===row.current)
  if(id<0)return `<div class="member-summary unresolved">${icon('disk',21)}<span class="stack-info"><strong>原盘 ${i+1} · ${esc(row.state)}</strong><small>${esc(row.identity)}</small></span></div>`
  const disk=disks[id]
  return `<button class="member-summary" data-act="diskInfo" data-i="${id}" title="查看 ${esc(disk.name)} 的磁盘详情">
   ${icon('disk',21)}<span class="stack-info"><strong>${esc(disk.name)} · ${bytes(disk.size)}</strong><small>${esc(row.identity)}</small></span>${readingBadge(reading(health,disk))}
  </button>`
 }
 return `<div class="pool-members"><div class="space-between"><strong>成员盘</strong><small>SMART · ${date(health?.checked)}</small></div>${rows.map(member).join('')}</div>`
}
function poolCard(v,inventory={}){
 const {array:a,rows,summary,warning,canMount}=memberInfo(v,inventory?.arrays,inventory?.members)
 const vol=paths().find(x=>x.name===v.name)
 const usage=vol?volumeUsage(vol):null,zfs=!!zfsLevels[v.level],single=v.level==='single'
 const syncing=a?.sync&&a.sync!=='idle'&&a.sync!=='frozen'
 const initializing=v.stage==='syncing'&&syncing&&!warning&&a.disks?.length===v.disks?.length&&
  (a.degraded===0||v.level==='5'&&a.degraded===1)&&['resync','recover'].includes(a.sync)
 const fs=inventory.fsChecks?.[v.name]
 const blocked=fs&&fs.status!=='clean'
 const issue=v.protection||v.identityIssue||warning||(blocked?'文件系统 · '+fsLabel(fs):'')
 const health=v.protection?'写入保护':initializing?'初次同步':a?.degraded>0?'降级':issue?'身份待核验':v.stage==='offline'?'已卸载':!v.mounted?'离线':a?.degraded<0?'状态未知':syncing?'同步中':'已挂载'
 const status=poolType(v)+(a?' · '+a.device:v.poolState?' · '+v.poolState:'')
 const attrs='data-volume="'+esc(v.name)+'"'
 const ids=single?[]:[[zfs?'存储池 GUID':'MD UUID',v.uuid||'待确认']]
 const details=[['固定路径','/'+v.name],...ids,[zfs?'文件系统 GUID':formatName(v)+' UUID',v.fsid||'待确认'],['状态',v.poolState||a?.state||v.stage],...rows.map((r,i)=>['原盘 '+(i+1),r.identity+' · '+r.state]),...a?[['MD 当前成员',a.disks?.join(' · ')||'暂未组装']]:[],['创建时间',date(v.created)]]
 return `<article class="card pool-view" data-pool="${esc(v.name)}">
 <div class="stack">
 <div class="line">${tile('storage',39)}<div class="stack-info grow"><strong>${esc(v.displayName||v.name)}</strong><small>${esc((v.displayName&&v.displayName!==v.name?v.name+' · ':'')+status)}</small></div>${tool('edit','修改显示名称','renamePool',attrs)}${pill(health,v.stage==='offline'?'gray':initializing?'blue':!v.mounted||issue||a?.degraded>0?'red':health==='已挂载'?'green':'orange')}</div>
 ${issue?hint(issue,'danger'):initializing?hint('同步完成后将自动核验成员和文件系统，再开放文件访问。'):v.stage==='offline'?hint('已保留数据和登记信息，重启后仍保持卸载。'):usage?`<div><div class="space-between"><small>已用 ${usage.used} / ${usage.total}</small><b>${usage.percent}%</b></div><div class="meter"><i style="width:${usage.percent}%"></i></div></div>`:hint('状态 '+v.stage+'。存储池和文件系统身份核验通过后才能挂载。','warning')}
 <div class="space-between"><small>${esc(summary)}</small>${v.mounted&&vol&&!v.protection?action('打开','folder','folder','compact',attrs)+(!syncing?action('卸载','unmount','disk','compact',attrs):''):action(v.protection?'核验并恢复':'挂载','mount','disk','compact',attrs+(canMount&&!v.replacement&&!blocked?'':' disabled'))}</div>
 ${recoveryButton(v)}
 ${blocked?action('查看离线维护','tab','activity','compact','data-tab="maintenance"'):''}
 ${!v.replacement&&!fsBusy(fs)&&!(v.active||v.mounted)&&!syncing?action('格式化与复用','reclaim','disk','compact danger',attrs):''}
 ${!v.replacement&&v.active&&!v.mounted&&!syncing?action('卸载写保护挂载','unmount','disk','compact',attrs):''}
 ${!initializing&&a?.degraded>0?hint('有 '+a.degraded+' 个成员异常。请优先检查独立备份与原始成员序列号。','danger'):''}
 ${syncing?syncProgress(a):''}
 </div>${poolMembers(rows,inventory)}
 <details><summary>卷身份与状态</summary>${hint(repairGuide(v.level,v.disks.length,v.disks[0]?.size||0))}${keyValues(details)}
 ${!v.replacement&&(v.mounted||v.active)&&!syncing?action('强制卸载','forceDetach','disk','compact danger',attrs):''}
 ${v.mounted&&!issue&&!syncing&&canMount?action('删除空存储池','removePool','trash','compact danger',attrs)+action('销毁存储池及文件','destroyPool','trash','compact danger',attrs):''}</details>
 </article>`
}

const healthLabel={ok:'通过',failed:'故障',warning:'警告',unknown:'未提供',standby:'休眠',absent:'上次未检测到'}
const healthColor={ok:'green',failed:'red',warning:'orange'}
function readingBadge(r){
 if(!r)return badge('未采样','gray')
 if(r.unresolved)return pill('故障待复查 · '+(healthLabel[r.state]||'未知'),'red')
 return pill((healthLabel[r.state]||'未知')+(r.temperature!=null?' · '+r.temperature+' °C':''),healthColor[r.state]||'gray')
}
const sameDisk=(d,r)=>(d.wwn||d.serial)&&d.wwn===r.wwn&&d.serial===r.serial
function reading(h,d){
 return h?.readings?.find(r=>sameDisk(d,r))||h?.absent?.find(r=>sameDisk(d,r))
}
function readingDetails(r){
 if(r?.state==='absent')return hint('上次离线前曾报告严重故障。请核对磁盘身份和备份，再手动扫描复查。','danger')
 if(!r)return hint('暂无此设备的健康记录。手动扫描会尝试唤醒休眠磁盘。')
 return `<div class="line">${readingBadge(r)} <small>${esc(r.detail)}</small></div>`+
  keyValues([['采样时间',date(r.at)],['通电时间',r.hours!=null?r.hours+' 小时':'—'],['已用寿命',r.lifeUsed!=null?r.lifeUsed+'%':'—'],['重映射 / 待定 / 不可修复扇区',[r.reallocated,r.pending,r.uncorrectable].join(' / ')],['介质错误',r.mediaErrors]])
}
async function scanSettings({policy:p},reload){
 const ok=await dialog('定期检查磁盘健康',
  field('扫描间隔（小时，0 为停用）','interval',p.interval,'number','required min="0" max="168"')+
  field('高温告警阈值（°C）','temperature',p.temperature,'number','required min="30" max="95"')+
  check('定时扫描允许唤醒休眠磁盘','wake',p.wake)+
  hint('只读采集 SMART。手动扫描会尝试唤醒设备。关闭定时扫描不影响阵列降级保护。推送渠道在个人设置中配置。'),
  {ok:'保存',submit:x=>hostAction({op:'smart-settings',health:{interval:Number(x.interval),temperature:Number(x.temperature),wake:!!x.wake}})})
 if(ok){notice('已保存健康检查计划');await reload()}
}

const storageTabs={pools:'存储池',disks:'物理磁盘',appdata:'应用数据',health:'健康与扫描',maintenance:'检查与修复',standby:'磁盘休眠'}
const storageNav=tab=>`<nav class="tabs" aria-label="存储分类">${Object.entries(storageTabs).map(([k,v])=>`<button data-act="tab" data-tab="${k}" aria-pressed="${tab===k}" class="${tab===k?'active':''}">${v}</button>`).join('')}</nav>`
const diskLine=(d,i,text,body)=>`<div class="card disk-line" data-i="${i}">${tile('disk',34)}
 <div class="stack-info"><strong>${esc(d.name)} · ${esc(d.model||d.bus?.toUpperCase())}</strong><small>${esc(d.serial||d.wwn||'无硬件标识')} · ${bytes(d.size)}</small>${text}</div>${body}</div>`
function standbyPage({disks=[],diskControls:cs={}}){
 return title('硬盘空闲计时','按磁盘身份保存，开机后重新应用。')+
  hint('限直连 ATA 机械数据盘。频繁启停会增加磨损，建议从 30 分钟开始。定时采样默认跳过休眠磁盘，文件访问、索引和阵列任务仍可能唤醒。')+
  disks.map((d,i)=>{
   if(d.dataPartition)return ''
   const c=cs[d.name],p=c?.policy
   const status=p?p.minutes?`空闲 ${p.minutes} 分钟`:'已关闭':'未配置'
   return diskLine(d,i,`<small>${esc(c?.blocked||c?.status||'由设备固件控制')}</small>`,
    `<div class="line">${c?.token||p?badge(status,p?.minutes?'blue':'gray'):''}${c?.token?action('设置','standby','settings','compact'):badge('不可设置','gray')}</div>`)
  }).join('')
}
async function setStandby(d,c,reload){
 const p=c.policy||{minutes:30,timeout:15}
 const values=[...Array.from({length:20},(_,i)=>i+1),...Array.from({length:11},(_,i)=>(i+1)*30)]
 const ok=await dialog('磁盘休眠 · '+d.name,
  keyValues([['设备',d.model],['序列号',d.serial]])+
  check('启用空闲休眠','enabled',!!p.minutes)+
  select('连续空闲时间','minutes',Object.fromEntries(values.map(n=>[n,`${n} 分钟`])),String(p.minutes||30))+
  field('发送命令的超时（秒）','timeout',p.timeout,'number','min="5" max="30" required')+
  hint('立即发送计时设置，可能唤醒磁盘。设备不一定支持该命令，实际生效时间由固件决定。关闭会显式禁用 ATA 待机计时器。','warning'),
  {ok:'应用设置',ready(form){const sync=()=>{form.elements.minutes.disabled=!form.elements.enabled.checked};form.elements.enabled.onchange=sync;sync()},
   submit:x=>hostAction({op:'disk-settings',name:d.name,token:c.token,standby:{minutes:x.enabled?Number(x.minutes):0,timeout:Number(x.timeout)}})})
 if(ok){await reload();notice('硬盘已接受计时设置')}
}
function scanPage({disks=[],diskControls:cs={},health:h},desc,controls){
 const missing=(h?.absent||[]).filter(r=>!disks.some(d=>sameDisk(d,r)))
 return title('SMART 健康采样',desc,controls)+(h?.problem?hint(h.problem,'warning'):'')+
  missing.map(r=>hint('故障盘未检测到 · '+(r.serial||r.wwn||r.name)+' · '+date(r.at)+'。请核对备份及设备连接。','danger')).join('')+
  disks.map((d,i)=>{
   if(d.dataPartition)return ''
   const r=reading(h,d),c=cs[d.name]
   return diskLine(d,i,`<small>${esc(r?.detail||'尚无记录')} · ${date(r?.at)}</small>`,readingBadge(r)+
    `<div class="toolbar">${action('详情','diskInfo','info','compact')}${c?.token?action('自检','diskTest','activity','compact',h?.running?'disabled':''):''}</div>`)
  }).join('')+
  hint('采样读取已有 SMART 数据。自检由受支持的硬盘执行，可能持续数小时。在物理磁盘中打开 SMART 完整报告查看结果。')
}
async function diskTest(d,c){
 const reply=await dialog('启动自检 · '+d.name,keyValues([['型号',d.model],['序列号',d.serial]])+
  select('检查范围','scope',{short:'短自检 · 基础诊断',long:'长自检 · 完整介质扫描'})+
  hint('自检会唤醒硬盘并增加负载。启动后无需保持窗口打开。若已有故障，请优先备份。','warning'),
  {ok:'启动自检',submit:x=>hostAction({op:'disk-test',name:d.name,token:c.token,action:x.scope})})
 if(reply)await view('自检命令已接受',pre(reply.text)+hint('请等待设备完成后查看 SMART 完整报告。'))
}
const fsBusy=j=>['queued','checking','repairing','verifying'].includes(j?.status)
const fsLabel=j=>({queued:'已排队',checking:j?.repair?'修复前检查中':'只读检查中',repairing:'修复中',verifying:'复查中',damaged:'发现异常',clean:'检查通过',error:'未通过',interrupted:'上次任务中断',unknown:'记录异常'})[j?.status]||'尚未检查'
function offlineControl(v,j,attr,busy){
 if(zfsLevels[v.level]||v.replacement||demo())return ''
 const offline=v.stage==='offline'&&!v.mounted&&!v.active,idle=offline&&!busy&&!fsBusy(j)&&j?.status!=='unknown'
 const color=fsBusy(j)?'blue':j?.status==='clean'?'green':j?'red':'gray'
 const running='可关闭窗口。请勿断电、拔盘或在其他终端挂载。'
 const help=fsBusy(j)?running:offline?'只读检查文件系统元数据。检查通过后可手动挂载。':'请先卸载存储池，再进行离线检查。'
 return `<div class="space-between wrap"><div class="stack-info">
 <b>${esc(formatName(v))} · 离线维护</b><small>${help}</small></div>
 <div class="toolbar">${j?pill(fsLabel(j),color)+action('检查报告','fs-result','info','compact',attr):''}
 ${idle?action('离线检查','fs-check','activity','compact',attr):''}
 ${idle&&j?.status==='damaged'?action('修复文件系统','fs-repair','warn','danger compact',attr):''}</div></div>`
}
async function offlineAction(inventory,name,op,reload){
 const v=inventory.volumes.find(x=>x.name===name),j=inventory.fsChecks?.[name]
 if(!v)return
 const label=(v.displayName||name)+' · '+formatName(v)
 if(op==='fs-result'){
  const {fsResult:f}=await hostInfo(op,name)
  if(!f?.status)return reload()
  return view('离线维护 · '+label,keyValues([['操作',f.repair?'修复并复查':'只读检查'],['状态',fsLabel(f)],['开始',f.started?date(f.started):'—'],['结束',f.ended?date(f.ended):'—']])+pre(f.text||'等待后台任务完成。'),{wide:true})
 }
 const repair=op==='fs-repair'
 if(repair&&j?.status!=='damaged')return reload()
 const text=repair?'将先复查，仍有问题时才会改写元数据。文件可能丢失或移至 lost+found。完成后再次只读检查，不会自动挂载。':'将核验磁盘与文件系统身份并只读检查，耗时取决于文件数量与磁盘速度。可以关闭此窗口。'
 const ok=await dialog((repair?'修复文件系统':'离线检查')+' · '+label,hint(text,repair?'danger':'warning')+
  (repair?check('已核对独立备份和硬件状态','backup',false,'yes','required'):''),
  {ok:repair?'开始修复':'开始检查',pass:repair,danger:repair,submit:x=>hostAction({op,name,token:repair?j.id:v.labelTag},x.password)})
 if(ok){await reload();notice('已提交离线维护，可在「检查与修复」查看结果')}
}
function maintenancePage({volumes=[],arrays=[],maintenance:ms={},fsChecks={}}){
 return title('检查与修复','在线池可检查一致性。降级池需先核对故障成员，再选择替换盘。')+
  (volumes.length?volumes.map(v=>{
   const m=ms[v.name]||{},a=arrays.find(a=>v.uuid&&v.uuid===a.uuid),attr=`data-volume="${esc(v.name)}"`
   const busy=a?.sync&&!['idle','frozen'].includes(a.sync)
   const mismatch=a?.mismatch
   return `<article class="card stack"><div class="space-between wrap">
    <div class="stack-info"><strong>${esc(v.displayName||v.name)} · ${esc(poolType(v))}</strong><small>${esc(m.reason||(m.action==='scrub'?'校验数据块并尝试用冗余副本恢复。':'核对成员之间的数据或校验信息。'))}</small></div>
    <div class="toolbar">${m.action?action(m.action==='scrub'?'启动 Scrub':'检查一致性','maintain','activity','compact',attr):''}
    ${recoveryButton(v)}${m.canRepair?action('修复校验','repair','warn','danger compact',attr):''}</div></div>
    ${busy?syncProgress(a):m.scan?`<p class="scan-summary">${esc(m.scan)}</p>`:mismatch!=null?`<small>内核报告的不一致扇区数 · ${esc(mismatch)}（计数不等同于错误文件数）</small>`:''}
    ${offlineControl(v,fsChecks[v.name],attr,busy)}
    ${!busy&&mismatch>0?hint('请先核对独立备份和 SMART 报告。镜像不一致时无法自动判断哪份正确。','danger'):''}
   </article>`
  }).join(''):empty('暂无托管存储池','storage'))+
  hint('检查会增加读写负载。RAID 5/6 的校验修复需要先在本次启动中完成检查。降级阵列须先核验成员，系统不会自动重建或格式化。')
}
async function maintain(inventory,name,repair,reload){
 const v=inventory.volumes.find(v=>v.name===name),m=inventory.maintenance[name]
 const op=repair?'repair':m.action
 const title=repair?'确认修复校验':op==='scrub'?'启动 ZFS Scrub':'启动 RAID 一致性检查'
 const text=repair?'修复会重写校验信息，不能判断原始文件是否正确，可能固化损坏的数据。先独立验证数据及备份。':op==='scrub'?'读取池内数据进行校验，有完整冗余副本时可自动修复。单盘不保证恢复。':'内核将读取阵列检查一致性。遇到读取错误时，部分级别可能尝试修复。'
 const ok=await dialog(`${title} · ${name}`,warningDemo()+hint(text+' 维护期间请勿拔盘。','warning')+
  (repair?field('请输入 REPAIR '+name,'confirm','','text','required')+check('已核对备份和设备状态','backup',false,'yes','required'):''),
  {ok:repair?'开始修复':'开始检查',danger:repair,submit:x=>hostAction({op:'pool-maintenance',name,token:v.uuid,action:op,confirm:x.confirm||''})})
 if(ok){await reload();notice(demo()?'模拟检查已完成':'维护请求已接受')}
}

export async function storage(w,params={}){
 let tab=Object.hasOwn(storageTabs,params.tab)?params.tab:'pools'
 let inventory,serial=0,polling=false,lastCheck=0,previous='',recovering=''
 const placement=placementView(w,()=>load())
 const recovery=recoveryView(w,(target='maintenance')=>w.navigate({tab:target}))
 const load=async(passive=false)=>{
  const n=++serial,reply=passive?await api('host?op=monitor',undefined,{background:true}):await hostInfo('inventory',tab==='appdata'&&placement.detailed?'bindings':'')
  if(w.closed||serial!==n)return
  const signature=JSON.stringify([reply,paths().map(v=>v.name)])
  lastCheck=performance.now()
  if(passive&&signature===previous)return
  previous=signature
  const offset=w.body.scrollTop
  const open=new Set([...w.body.querySelectorAll('[data-pool] details[open]')].map(d=>d.closest('[data-pool]').dataset.pool))
  const focused=document.activeElement?.closest('[data-pool]')?.dataset.pool
  const focusSummary=focused&&document.activeElement.tagName==='SUMMARY'
  inventory=reply
  const {features:f={},disks=[],arrays=[],volumes=[],health:h}=inventory
  const free=disks.filter(d=>!d.blocked).length
  const pools=volumes.map(v=>poolCard(v,inventory)).join('')
  const other=arrays.filter(a=>!a.uuid||!volumes.some(v=>v.uuid===a.uuid)).map(a=>`<article class="card stack"><div class="space-between"><h3>${esc(a.device)} · ${esc(a.level)}</h3>${badge('非托管','gray')}</div><p>${esc(a.state)} · ${bytes(a.size)} · ${esc(a.disks?.join(' + '))}</p><small>阵列仍占用成员盘。请先扫描并接管，挂载即可访问数据。</small>${action('检查已有阵列','discover','disk','compact')}</article>`).join('')
  const sys=inventory.systemSpace,physical=disks.filter(d=>!d.dataPartition).length
  const systemCard=sys?`<article class="card stack"><div class="space-between wrap"><h3>系统分区</h3><small>系统和应用专用</small></div>
   ${pair([['已用 / 总量',bytes(sys.used)+' / '+bytes(sys.total)],['可用',bytes(sys.free)],['维护预留',bytes(sys.reserved)]])}
   <progress max="${sys.total||1}" value="${sys.used}" aria-label="系统分区使用量"></progress>
   <small>文件系统保留 ${bytes(Math.max(0,sys.total-sys.used-sys.free))}，已从可用空间扣除。扣除维护预留后可分配 ${bytes(sys.available)}。</small>
   ${sys.available<268435456?hint('可分配空间不足 256 MiB，不能新建虚拟内存。安装软件前须核对剩余空间。','warning'):''}</article>`:''
  const schedule=h?.policy?.interval?'每 '+h.policy.interval+' 小时采样':'定时扫描已停用'
  const desc=h?.running?'正在读取 SMART 数据…':f.smart?schedule+' · 最近检查 '+date(h?.checked):'未安装 smartmontools'
  const controls=f.smart&&h?action('扫描计划','scanPlan','settings','compact',h.running?'disabled':'')+action('立即扫描','scan','activity','compact',h.running?'disabled':''):!f.smart&&state.me.managed?action('安装 SMART 组件','installSmart','plus','compact'):''
  let content=''
  if(tab==='pools')content=title('存储池',`${volumes.length} 个托管池 · ${physical} 块物理磁盘 · ${free} 个候选设备`,action('扫描已有池','discover','activity','compact')+action('新建存储池','create','plus','primary',f.raid||f.single||f.zfs?'':'disabled'))+
   warningDemo('模拟磁盘，可用 sdc 和 sdd 体验镜像存储池。')+
   `<div class="stack">${pools||empty('尚未创建存储池。请选择数据盘或预留分区，也可以扫描已有池。','storage')}${other}${systemCard}</div>`+(!f.xfs&&state.me.managed?title('XFS · 可选','为单盘和 MD 阵列提供另一种文件系统。',action('安装 XFS 工具','installXFS','disk','compact')):'')+zfsSetup(f)
  if(tab==='appdata')content=placement.html(inventory)
  if(tab==='disks')content=title('物理磁盘',`${physical} 块整盘 · ${free} 个设备可预检`,action('健康与扫描','tab','activity','compact','data-tab="health"'))+`${disks.length?`<div class="table-wrap adapt"><table><thead><tr><th>设备</th><th>容量</th><th>健康 / 温度</th><th>使用状态</th><th></th></tr></thead><tbody>${disks.map((v,i)=>`<tr data-i="${i}"><td><div class="line">${icon('disk',22)}<div class="stack-info"><strong>${esc(v.name)}${v.model?" · "+esc(v.model):""}</strong><small>${esc(v.serial||v.wwn||'无稳定标识')}</small></div></div></td>
    <td data-label="容量">${bytes(v.size)}</td><td data-label="健康">${v.dataPartition?badge('随系统盘','gray'):readingBadge(reading(h,v))}</td><td data-label="使用状态">${v.blocked?badge(v.blocked,'gray'):badge(v.reusable?'已释放 · 可复用':'可检查','green')}</td>
    <td class="actions"><div class="toolbar">${action('详情','diskInfo','info','compact')}${v.resettable?action('复用','resetDisk','disk','compact'):''}${f.smart&&!v.dataPartition?tool('activity','SMART 完整报告（可能唤醒设备）','smart'):''}</div></td></tr>`).join('')}</tbody></table></div>`:empty('未找到整盘','disk')}
   <small>容量按 1024 进位。预留数据分区仅可创建独立单盘池。系统分区始终不可选。${f.raid?'':'未就绪的 RAID 需检查 mdadm 及 ext4 工具。'}</small>`
  if(tab==='health')content=scanPage(inventory,desc,controls)
  if(tab==='maintenance')content=maintenancePage(inventory)
  if(tab==='standby')content=standbyPage(inventory)
  w.html(`<div class="page storage-page">${storageNav(tab)}${content}</div>`)
  if(tab==='appdata')placement.mount(inventory)
  for(const card of w.body.querySelectorAll('[data-pool]')){
   const details=$('details',card)
   if(details&&open.has(card.dataset.pool))details.open=true
   if(focusSummary&&card.dataset.pool===focused)$('summary',card)?.focus({preventScroll:true})
  }
  w.body.scrollTop=offset
 }
 w.navigate=async p=>{
  if(!Object.hasOwn(storageTabs,p.tab))return
  recovering='';recovery.close()
  tab=p.tab;w.body.scrollTop=0;previous=''
  await load(tab!=='appdata')
 }
 w.act=async(act,b)=>{
  if(act==='tab')return w.navigate({tab:b.dataset.tab})
  if(act==='recover'){
   const v=inventory.volumes.find(v=>v.name===b.dataset.volume)
   if(!v)return
   serial++;tab='maintenance';recovering=v.name
   w.body.scrollTop=0
   w.html(`<div class="page storage-page">${storageNav(tab)}<div class="recovery-pane stack"></div></div>`)
   return recovery.show(v)
  }
  if(recovering)return recovery.act(act)
  if(['fs-check','fs-result','fs-repair'].includes(act))return offlineAction(inventory,b.dataset.volume,act,load)
  if(act==='maintain'||act==='repair')return maintain(inventory,b.dataset.volume,act==='repair',load)
  if(tab==='appdata')return placement.act(act,b,inventory)
  if(act==='renamePool'){
   const v=inventory.volumes.find(v=>v.name===b.dataset.volume)
   const done=await dialog('修改显示名称',
    field('显示名称','displayName',v.displayName||v.name,'text','maxlength="40" required')+
    hint('固定标识 '+v.name+' · 不移动文件，不改变路径和已有权限。'),{
    ok:'保存',submit:x=>{
     if(!x.displayName.trim())throw Error('请填写显示名称')
     return hostAction({op:'pool-label',name:v.name,displayName:x.displayName.trim(),token:v.labelTag})
    }})
   if(done){await sync(true);await load();notice('存储池显示名称已更新')}
   return
  }
  if(act==='discover')return discoverPools(load)
  if(act==='destroyPool')return removePool(b.dataset.volume,load,true)
  if(act==='unmount'||act==='forceDetach')return detachPool(b.dataset.volume,act==='forceDetach',load)
  if(act==='reclaim')return reclaimPool(b.dataset.volume,inventory,load)
  if(act==='create')return createPool(inventory,load)
  if(act==='zfsJournal')return openApp('events',{tab:'journal',unit:'zfs-load-module.service'})
  if(act==='zfsHistory')return openApp('events',{tab:'maintenance'})
  if(act==='prepareZFS')return installFeature(w,'zfs',load)
  if(act==='installXFS')return installFeature(w,'xfs',load)
  if(act==='installSmart')return installFeature(w,'smart',load)
  if(act==='folder')return openApp('adminfiles',{path:'/'+b.dataset.volume})
  if(act==='removePool')return removePool(b.dataset.volume,load)
  if(act==='scanPlan')return scanSettings(inventory.health,load)
  if(act==='scan'){
   b.disabled=true
   try{await hostAction({op:'smart-scan'});await load();notice(inventory.health?.running?'已启动健康扫描':'健康扫描已完成')}
   finally{b.disabled=false}
   return
  }
  if(act==='mount'){
   const ok=await dialog('挂载存储池 · '+b.dataset.volume,hint('请先确认故障已排除且备份可用。系统将核验成员身份、存储池和文件系统，验证通过后才开放读写。'),{ok:'核验并挂载',submit:()=>hostAction({op:'mount',name:b.dataset.volume})})
   if(ok){await sync();await load()}
   return
  }
  const d=inventory.disks[Number(b.closest('[data-i]').dataset.i)]
  if(act==='resetDisk')return reclaimPool('',inventory,load,d.name)
  if(act==='diskTest')return diskTest(d,inventory.diskControls[d.name])
  if(act==='standby')return setStandby(d,inventory.diskControls[d.name],load)
  if(act==='diskInfo'){
   if(d.dataPartition)return view('预留数据分区 · '+d.name,hint('这是系统盘上的独立数据分区，只支持单盘 ext4 或 XFS 存储池。磁盘健康和温度请在对应整盘中查看。系统分区不会被纳入存储池。')+keyValues([['来源',d.model],['分区标识',d.dataPartition],['容量',bytes(d.size)],['逻辑扇区',d.sector+' 字节'],['挂载点',d.mounts?.join(' · ')||'无'],['文件系统',d.fstype||'未识别'],['使用状态',d.blocked||'可预检']]))
   const h=inventory.health,history=h?.previous?.filter(r=>sameDisk(d,r))||[]
   return view('磁盘详情 · '+d.name,readingDetails(reading(h,d))+
    `<details><summary>历史记录 · ${history.length}</summary>${history.map(r=>`<p>${date(r.at)}　${readingBadge(r)}　${esc(r.detail)}</p>`).join('')}</details>`+
    keyValues([['型号',d.model],['序列号',d.serial],['WWN',d.wwn],['接口',d.bus?.toUpperCase()],['容量',d.size+' 字节'],['逻辑扇区',d.sector+' 字节'],['设备号',d.device],['设备代次',d.sequence],['挂载点',d.mounts?.join(' · ')||'无'],['文件系统',d.fstype||'未识别'],['使用状态',d.blocked||'未发现占用，仍需预检']]))
  }
  if(act==='smart'){
   b.disabled=true
   try{const info=await hostInfo('smart',d.name);await view('SMART · '+d.name,pre(info.text),{wide:true})}
   finally{b.disabled=false}
  }
 }
 w.refresh=()=>recovering?recovery.act('recovery-refresh'):load()
 w.repeat(async()=>{
  const busy=inventory?.health?.running||Object.values(inventory?.fsChecks||{}).some(fsBusy)||Object.values(inventory?.maintenance||{}).some(m=>m.scan?.includes('in progress'))||inventory?.volumes?.some(v=>v.stage==='syncing')||inventory?.arrays?.some(a=>a.sync&&a.sync!=='idle')
  if(recovering||tab==='appdata'||!inventory||polling||performance.now()-lastCheck<(busy?2500:14500)||w.layers.length)return
  polling=true
  try{await load(true)}finally{polling=false}
 },3000)
 await load()
}
