import {$,api,state,demo,hostInfo,hostAction,icon,tile,esc,action,tool,badge,pill,hint,empty,field,select,check,dialog,view,pre,bytes,date,openApp,notice,paths} from './core.js'
import {sync,volumeUsage} from './overview.js'
import {memberInfo} from './storage-members.js'

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''
const keyValues=rows=>`<dl class="kv">${rows.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`

const raidLevels={'1':'RAID 1 · 双盘镜像','5':'RAID 5 · 单校验','6':'RAID 6 · 双校验','10':'RAID 10 · 镜像与条带'}
const zfsLevels={zfs:'ZFS · 单盘','zfs-mirror':'ZFS · 双盘镜像','zfs-raidz1':'ZFS · RAIDZ1','zfs-raidz2':'ZFS · RAIDZ2'}
const levelName=level=>raidLevels[level]||zfsLevels[level]||(level==='single'?'ext4 · 单盘':'暂不可用')
function zfsSetup(f){
 if(f.zfs)return ''
 if(f.zfsBlocked)return hint('ZFS 自动导入保护异常。请先按恢复指南检查 systemd 的导入和挂载配置。','warning')
 if(f.zfsTools&&!f.zfsModule)return hint('已安装 OpenZFS，当前内核未加载模块。请核对内核头文件、DKMS 编译结果和安全启动签名，再安排重启。','warning')
 return title('OpenZFS · 可选','安装后可新建 ZFS 单盘、镜像或 RAIDZ 存储池。',state.me.managed?action('准备 OpenZFS','prepareZFS','storage','compact'):'')
}
async function createPool({disks=[],features:f},reload){
 const options={...f.raid?raidLevels:{},...f.single?{single:levelName('single')}:{},...f.zfs?zfsLevels:{}}
 const pick=disks.filter(d=>!d.blocked)
 if(!pick.length)return view('可用磁盘不足',hint('需要至少一块未占用的空白整盘。请勿为了通过检查而直接清除签名。','warning'))
 const plan=await dialog('新建存储池',`<div class="form-grid">${field('卷名','name','','text','placeholder="例如 archive" required pattern="[a-z][a-z0-9_]{0,14}"')}${select('存储类型','level',options,pick.length>=2&&f.raid?'1':f.single?'single':f.zfs?'zfs':'1')}</div>
 <div class="stack compact"><strong>选择成员磁盘</strong>
 <div class="checklist">${pick.map(d=>check(`${d.name} · ${bytes(d.size)} · ${d.serial||d.wwn}`,'disks',false,d.name)).join('')}</div></div>
 <p class="raid-label"></p>${hint('多盘要求容量、逻辑扇区一致。系统会再次检查签名、占用和设备身份。预览不会写入磁盘。')}`,{
  wide:true,ok:'检查并预览',progress:'检查设备…',ready(form){
   const update=()=>{
    const values=new FormData(form),n=values.getAll('disks').length,level=values.get('level')
    const tips={single:'仅 1 盘，无冗余',zfs:'仅 1 盘，无冗余','zfs-mirror':'仅 2 盘，允许 1 盘故障','zfs-raidz1':'至少 3 盘，允许 1 盘故障','zfs-raidz2':'至少 4 盘，允许 2 盘故障','1':'仅 2 盘，允许 1 盘故障','5':'至少 3 盘，允许 1 盘故障','6':'至少 4 盘，允许 2 盘故障','10':'至少 4 盘且为偶数，容错取决于镜像组'}
    $('.raid-label',form).textContent=`已选 ${n} 块  ·  ${tips[level]}`
   }
   form.onchange=update;update()
  },submit:async(x,fd)=>{
   const res=await hostAction({op:'plan',level:x.level,name:x.name,disks:fd.getAll('disks')})
   return res.plan
  }
 })
 if(!plan)return
 const result=await dialog(demo()?'确认创建演示卷':'确认清除磁盘并创建存储池',
  warningDemo('本页只修改模拟磁盘与临时文件夹。')+
  hint('此操作将改写所选整盘。抽样无数据不能证明整盘为空。请逐一对照设备序列号并确认独立备份可恢复。','danger')+
  pair([['卷名',plan.name],['存储类型',levelName(plan.level)],['理论容量',bytes(plan.capacity)]])+
  `<div class="stack compact">${plan.disks.map(v=>`<div class="card inset selectable"><strong>${esc(v.name)}${v.model?" · "+esc(v.model):""}</strong><p>SN ${esc(v.serial||'—')} · WWN ${esc(v.wwn||'—')} · ${bytes(v.size)}</p></div>`).join('')}</div>
   <p>请在两分钟内输入 <strong class="mono selectable">${esc(plan.phrase)}</strong>。提交后请勿断电。</p>`+
  field('确认短语','confirm','','text','required spellcheck="false"')+
  check('已核对全部成员及备份，理解存储池无法代替备份。','accept',false,'yes','required'),
  {wide:true,danger:true,pass:true,ok:demo()?'创建演示卷':'清除并创建',progress:'正在创建…',submit:async x=>{
   if(x.confirm!==plan.phrase)throw Error('确认短语不匹配')
   if(Date.now()>Date.parse(plan.expires))throw Error('预览已过期，请关闭窗口重新预览')
   return hostAction({op:'commit',confirm:x.confirm,token:plan.token},x.password)
  }})
 if(result){notice('已创建存储池');await sync();await reload()}
}

async function removePool(name,reload){
 const {plan}=await hostAction({op:'delete-plan',name})
 const result=await dialog('删除存储池 · '+name,
  warningDemo()+
  hint('此操作会卸载存储池并销毁文件系统或池标识。无法从界面撤销，也不能安全擦除旧数据。请先确认独立备份可用。','danger')+
  keyValues([['存储类型',levelName(plan.level)],...plan.disks.map(d=>[d.name,d.serial||d.wwn])])+
  `<p>请在两分钟内输入 <strong class="mono selectable">${esc(plan.phrase)}</strong></p>`+
  field('确认短语','confirm','','text','required spellcheck="false"')+
  check('我已确认存储池为空，且成员盘与操作目标一致。','accept',false,'yes','required'),
  {danger:true,pass:true,ok:'删除存储池',progress:'正在删除…',submit:x=>{
   if(x.confirm!==plan.phrase)throw Error('确认短语不匹配')
   return hostAction({op:'delete',name,token:plan.token,confirm:x.confirm},x.password)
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
function poolCard(v,inventory={}){
 const {array:a,rows,summary,warning,canMount}=memberInfo(v,inventory?.arrays,inventory?.members)
 const vol=paths().find(x=>x.name===v.name)
 const usage=vol?volumeUsage(vol):null,local=v.name==='local',zfs=!!zfsLevels[v.level],single=v.level==='single'
 const syncing=a?.sync&&a.sync!=='idle'&&a.sync!=='frozen'
 const initializing=v.stage==='syncing'&&syncing&&!warning&&a.disks?.length===v.disks?.length&&
  (a.degraded===0||v.level==='5'&&a.degraded===1)&&['resync','recover'].includes(a.sync)
 const issue=v.protection||v.identityIssue||!local&&warning
 const health=local?'已连接':v.protection?'写入保护':initializing?'初次同步':a?.degraded>0?'降级':issue?'身份待核验':!v.mounted?'离线':a?.degraded<0?'状态未知':syncing?'同步中':'已挂载'
 const status=local?'/local · 系统数据目录':levelName(v.level)+(a?' · ext4 · '+a.device:v.poolState?' · '+v.poolState:'')
 const attrs='data-volume="'+esc(v.name)+'"'
 const ids=single?[]:[[zfs?'存储池 GUID':'MD UUID',v.uuid||'待确认']]
 const details=[...ids,[zfs?'文件系统 GUID':'ext4 UUID',v.fsid||'待确认'],['状态',v.poolState||a?.state||v.stage],...rows.map((r,i)=>['原盘 '+(i+1),r.identity+' · '+r.state]),...a?[['MD 当前成员',a.disks?.join(' · ')||'暂未组装']]:[],['创建时间',date(v.created)]]
 return `<article class="card stack" data-pool="${esc(v.name)}">
 <div class="line">${tile(local?'files':'storage',39)}<div class="stack-info grow"><strong>${local?'本地存储':esc(v.name)}</strong><small>${esc(status)}</small></div>${pill(health,initializing?'blue':!v.mounted||issue||a?.degraded>0?'red':local||health==='已挂载'?'green':'orange')}</div>
 ${issue?hint(issue,'danger'):initializing?hint('同步完成后将自动核验成员和文件系统，再开放文件访问。'):usage?`<div><div class="space-between"><small>已用 ${usage.used} / ${usage.total}</small><b>${usage.percent}%</b></div><div class="meter ${local?'violet':''}"><i style="width:${usage.percent}%"></i></div></div>`:hint('状态 '+v.stage+'。存储池和文件系统身份核验通过后才能挂载。','warning')}
 <div class="space-between"><small>${local?'独立于托管存储池':esc(summary)}</small>${v.mounted&&vol&&!v.protection?action('打开','folder','folder','compact',attrs):action(v.protection?'核验并恢复':'挂载','mount','disk','compact',attrs+(canMount?'':' disabled'))}</div>
 ${!initializing&&a?.degraded>0?hint('有 '+a.degraded+' 个成员异常。请优先检查独立备份与原始成员序列号。','danger'):''}
 ${syncing?syncProgress(a):''}
 ${local?'':`<details><summary>卷身份与状态</summary>${keyValues(details)}
 ${v.mounted&&!issue&&!syncing&&canMount?action('删除空存储池','removePool','trash','compact danger',attrs):''}</details>`}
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

export async function storage(w){
 let inventory,serial=0,polling=false,lastCheck=0,previous=''
 const load=async(passive=false)=>{
  const n=++serial,reply=passive?await api('host?op=monitor',undefined,{background:true}):await hostInfo('inventory')
  if(w.closed||serial!==n)return
  const signature=JSON.stringify([reply,paths().map(v=>v.name)])
  lastCheck=Date.now()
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
  const other=arrays.filter(a=>!a.uuid||!volumes.some(v=>v.uuid===a.uuid)).map(a=>`<article class="card stack"><div class="space-between"><h3>${esc(a.device)} · ${esc(a.level)}</h3>${badge('非托管','gray')}</div><p>${esc(a.state)} · ${bytes(a.size)} · ${esc(a.disks?.join(' + '))}</p></article>`).join('')
  const sys=paths().find(v=>v.name==='local')
  const schedule=h?.policy?.interval?'每 '+h.policy.interval+' 小时采样':'定时扫描已停用'
  const desc=h?.running?'正在读取 SMART 数据…':f.smart?schedule+' · 最近检查 '+date(h?.checked):'未安装 smartmontools'
  const controls=f.smart&&h?action('扫描计划','scanPlan','settings','compact',h.running?'disabled':'')+action('立即扫描','scan','activity','compact',h.running?'disabled':''):''
  w.html(`<div class="page">
   ${title('存储池与磁盘',`${volumes.length} 个存储池 · ${disks.length} 块物理磁盘 · ${free} 块候选盘`,action('新建存储池','create','plus','primary',f.raid||f.single||f.zfs?'':'disabled'))}
   ${warningDemo('模拟磁盘，可用 sdc 和 sdd 体验镜像存储池。')}
   <div class="grid2">${pools}${other}${sys?poolCard({...sys,mounted:true}):''}</div>
   ${zfsSetup(f)}
   ${title('物理磁盘',desc,controls)}
   ${h?.problem?hint(h.problem,'warning'):''}
   ${disks.length?`<div class="table-wrap adapt"><table><thead><tr><th>设备</th><th>容量</th><th>健康 / 温度</th><th>使用状态</th><th></th></tr></thead><tbody>${disks.map((v,i)=>`<tr data-i="${i}"><td><div class="line">${icon('disk',22)}<div class="stack-info"><strong>${esc(v.name)}${v.model?" · "+esc(v.model):""}</strong><small>${esc(v.serial||v.wwn||'无稳定标识')}</small></div></div></td>
    <td data-label="容量">${bytes(v.size)}</td><td data-label="健康">${readingBadge(reading(h,v))}</td><td data-label="使用状态">${v.blocked?badge(v.blocked,'gray'):badge('可检查','green')}</td>
    <td class="actions"><div class="toolbar">${action('详情','diskInfo','info','compact')}${f.smart?tool('activity','SMART 完整报告（可能唤醒设备）','smart'):''}</div></td></tr>`).join('')}</tbody></table></div>`:empty('未找到整盘','disk')}
   <small>容量按 1024 进位。只允许使用身份可验证的空白整盘。${f.raid?'':'未就绪的 RAID 需检查 mdadm 及 ext4 工具。'}</small></div>`)
  for(const card of w.body.querySelectorAll('[data-pool]')){
   const details=$('details',card)
   if(details&&open.has(card.dataset.pool))details.open=true
   if(focusSummary&&card.dataset.pool===focused)$('summary',card)?.focus({preventScroll:true})
  }
  w.body.scrollTop=offset
 }
 w.act=async(act,b)=>{
  if(act==='create')return createPool(inventory,load)
  if(act==='prepareZFS')return openApp('system',{tab:'patch',preset:'zfs'})
  if(act==='folder')return openApp('files',{path:'/'+b.dataset.volume})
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
  const d=inventory.disks[Number(b.closest('tr').dataset.i)]
  if(act==='diskInfo'){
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
 w.refresh=()=>load()
 w.repeat(async()=>{
  const busy=inventory?.health?.running||inventory?.volumes?.some(v=>v.stage==='syncing')||inventory?.arrays?.some(a=>a.sync&&a.sync!=='idle')
  if(!inventory||polling||Date.now()-lastCheck<(busy?2500:14500)||$('dialog[open]'))return
  polling=true
  try{await load(true)}finally{polling=false}
 },3000)
 await load()
}
