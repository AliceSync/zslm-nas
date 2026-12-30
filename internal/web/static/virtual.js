import {$,$$,demo,api,hostInfo,hostAction,tile,esc,action,tool,pill,badge,hint,empty,field,select,check,dialog,view,notice,paths} from './core.js'
import {pathField,bindPaths} from './files.js'
import {openVNC} from './console.js'

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''
const keyValues=rows=>`<dl class="kv">${rows.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`
const vmStates={running:'运行中','shut off':'已关机',paused:'已暂停',blocked:'阻塞',crashed:'异常',unknown:'身份或服务异常',idle:'空闲'}
const verbs={start:'启动',shutdown:'关机',reboot:'重启',destroy:'强制关机',eject:'弹出镜像',delete:'删除'}
const buses={virtio:'VirtIO 块设备',sata:'SATA',scsi:'VirtIO SCSI'}
const formats={raw:'RAW · 预留容量',qcow2:'QCOW2 · 按需增长'}
const networks={virtio:'VirtIO',e1000e:'Intel E1000E',rtl8139:'Realtek 8139'}
const caching={none:'直通 · none',directsync:'同步 · directsync',writethrough:'写穿 · writethrough',writeback:'写回 · writeback'}
const videos={vga:'标准 VGA',virtio:'VirtIO GPU',qxl:'QXL'}
const cpuModels={default:'虚拟机默认', 'host-model':'主机近似', 'host-passthrough':'主机直通'}
const poolLabel=p=>p==='local'?'主机系统盘':p
function driveCard(d,i,pools){
 const boot=i===0,fixed=!!d.slot,label=fixed?'硬盘 '+d.slot:boot?'虚拟机系统盘':'新数据盘'
 const removal=boot?badge('启动盘'):fixed?check('断开并保留镜像','detach'+i,d.detached):tool('close','移除新磁盘','remove-disk')
 const summary=fixed?`${poolLabel(d.pool)} · ${d.size} GiB · ${d.format.toUpperCase()}`:''
 return `<div class="card stack vm-disk" data-disk="${i}">
   <div class="space-between"><div><strong>${label}</strong> <small>${esc(summary)}</small></div>${removal}</div>
   ${!fixed?`<div class="vm-locations">${select('位置','pool'+i,pools,d.pool||'local')}
    ${field('容量 GiB',i?'size'+i:'disk',d.size||8,'number',`min="${boot?4:1}" max="4096" required`)}
    ${select('格式','format'+i,formats,d.format||'qcow2')}</div>`:''}
   <div class="form-grid pair">${select('硬盘总线','bus'+i,buses,d.bus||'virtio')}${select('缓存策略','cache'+i,caching,d.cache||'none')}</div>
 </div>`
}
function vmEditor(v,path,pools,kvm){
 const editing=!!v.uuid
 const boot=editing?`<div class="line">${tile('vm',38)}<div><strong>${esc(v.name)}</strong><small> · 已关机 · 配置 ${v.revision}</small></div></div>`:
   field('名称','name','','text','required placeholder="debian-lab" pattern="[a-z][a-z0-9_\\-]{0,30}"')+
   pathField('ISO 9660 安装镜像（最大 16 GiB）','path',path||'','iso')+
   field('发布方 SHA-256（可选）','sha256','','text','pattern="[A-Fa-f0-9]{64}" maxlength="64" spellcheck="false" placeholder="系统将计算并复核副本，填写后额外对照发布方摘要"')
 const peripherals=`<details class="vm-devices"><summary>高级硬件 · 处理器、显卡和外设</summary>
   <div class="form-grid">${select('CPU 模式','cpuModel',kvm?cpuModels:{default:cpuModels.default},v.cpuModel||'default')}
   ${select('显示驱动','video',videos,v.video||'vga')}</div><div class="toolbar">
   ${check('USB 数位板','tablet',v.tablet)}${check('随机数设备','rng',v.rng)}${check('内存气球','balloon',v.balloon)}
   ${editing?check('装入原安装镜像','iso',v.iso):''}</div></details>`
 return boot+
   `<div class="vm-resources">${field('vCPU 数量','cpus',v.cpus,'number','min="1" max="32" required')}${field('内存 MiB','memory',v.memory,'number','min="512" max="131072" required')}
   ${select('网卡（接入前请启动虚拟网络）','net',{none:'隔离 · 无网卡',...networks},v.network?v.nic:'none')}</div>`+peripherals+
   `<div class="space-between"><strong>虚拟磁盘 <small data-drive-count></small></strong>${action('添加硬盘','add-disk','plus','compact')}</div>
    <div class="stack" data-drives>${v.disks.map((d,i)=>driveCard(d,i,pools)).join('')}</div>`+
   hint(editing?'更改总线前请确认客户机已有对应驱动。断开的镜像仍占用原池，重新连接时取消勾选即可。':'请只使用可信安装镜像。系统盘须另留 4 GiB 和光盘副本空间，其他池须另留 1 GiB。按需增长的镜像仍需监控剩余空间。')
}
function bindEditor(form,v,pools){
 bindPaths(form)
 const drives=$('[data-drives]',form),add=$('[data-act=add-disk]',form)
 let serial=v.disks.length
 function recount(){
  const count=drives.childElementCount
  add.disabled=count>=8
  $('[data-drive-count]',form).textContent=count+' / 8'
 }
 add.onclick=()=>{
  if(drives.childElementCount>=8)return
  drives.insertAdjacentHTML('beforeend',driveCard({},serial++,pools))
  drives.lastElementChild.scrollIntoView({block:'nearest'})
  recount()
 }
 drives.onclick=e=>{
  const b=e.target.closest('[data-act=remove-disk]')
  if(b){b.closest('[data-disk]').remove();recount()}
 }
 recount()
}
function readEditor(v,x,form){
 const disks=$$('[data-disk]',form).map(row=>{
  const i=Number(row.dataset.disk),existing=v.disks[i]?.slot?v.disks[i]:null
  return {
   ...(existing||{pool:x['pool'+i],size:Number(x[i?'size'+i:'disk']),format:x['format'+i]}),
   bus:x['bus'+i],cache:x['cache'+i],detached:!!x['detach'+i]
  }
 })
 return {name:v.name||x.name,uuid:v.uuid,revision:v.revision,cpus:Number(x.cpus),memory:Number(x.memory),disks,network:x.net!=='none',
  nic:x.net==='none'?v.nic||'virtio':x.net,video:x.video,cpuModel:x.cpuModel,tablet:!!x.tablet,rng:!!x.rng,balloon:!!x.balloon,iso:!v.uuid||!!x.iso,sha256:x.sha256}
}
function details(v){
 return keyValues([['名称',v.name],['UUID',v.uuid],['引擎',v.engine],['CPU 模式',cpuModels[v.cpuModel]],['视频',videos[v.video]],['网卡',v.network?networks[v.nic]:'无网卡'],['ISO SHA-256',v.sha256||'演示镜像']])+
 v.disks.map(d=>`<div class="card stack"><div class="space-between"><strong>硬盘 ${d.slot} · ${esc(poolLabel(d.pool))} · ${d.size} GiB</strong>${d.detached?badge('已断开','gray'):badge('已连接','green')}</div>
  <small>${esc(d.format.toUpperCase())} · ${esc(buses[d.bus])} · ${esc(caching[d.cache])}</small></div>`).join('')
}

async function networkSettings(){
 const {vmNetwork:n}=await hostInfo('vm-network')
 const choices={'':'选择操作'}
 if(!n.active)choices.start='启动默认网络'
 if(n.autostart)choices.disable='关闭开机启动'
 else if(n.active)choices.enable='开启开机启动'
 if(n.active&&!n.ports)choices.stop='停止默认网络'
 const body=keyValues([['默认 NAT',n.active?'运行中':'已停止'],['开机启动',n.autostart?'已开启':'已关闭'],
   ['网段',n.subnet],['虚拟网桥',n.bridge],['已连接网卡',String(n.ports)]])+
   hint('接入 NAT 的虚拟机可以访问主机和主机可达的网络。只给可信来宾启用网卡，离线安装可保留无网卡模式。','warning')+
   (!n.active?hint('启动并核对运行状态后，可再打开此处设置开机启动。'):n.ports?hint('仍有网卡在使用，必须先关闭这些虚拟机才能停网。'):'')
 if(Object.keys(choices).length===1)return view('虚拟网络 · default',body)
 const result=await dialog('虚拟网络 · default',body+select('管理默认网络','netAction',choices,'','required'),{
   ok:'应用',submit:({netAction})=>hostAction({op:'vm-network',action:netAction,name:'default',token:n.token})
 })
 if(result){
  const s=result.vmNetwork
  notice('默认 NAT '+(s.active?'运行中':'已停止')+'，开机启动'+(s.autostart?'已开启':'已关闭'))
 }
}

export async function virtual(w,params={}){
 let data,stamp='',pending,busy=false,lastRead=0
 const load=(background=false)=>{
  if(pending)return pending
  pending=render(background).finally(()=>{pending=null;lastRead=performance.now()})
  return pending
 }
 const render=async background=>{
  const d=await api('host?op=vms',undefined,{background})
  if(w.closed)return
  if(JSON.stringify(d)===stamp&&$('.page',w.body))return
  data=d;stamp=JSON.stringify(d)
  const {vms=[],features}=data
  w.html(`<div class="page">${title('虚拟机',features.kvm?'QEMU / KVM · 硬件加速':'QEMU · 软件模拟',(features.libvirt?action('虚拟网络','network','network'):'')+action('安装虚拟机','new','plus','primary',features.libvirt?'':'disabled'))}
   ${!features.libvirt?hint('主机未安装 libvirt 和 QEMU 组件，暂时无法创建虚拟机。','warning'):warningDemo('演示使用模拟硬件和存储池。图形安装控制台需在正式主机使用。')}
   ${vms.length?`<div class="grid2">${vms.map((v,i)=>{
    const live=v.state==='running',off=v.state==='shut off',error=v.state==='unknown'
    return `<article class="card stack" data-i="${i}">
     <div class="line">${tile('vm',44)}<div class="stack-info grow"><strong>${esc(v.name)}</strong><small>${esc(v.engine.toUpperCase())} · ${v.network?'默认 NAT':'网络隔离'}</small></div>
      ${pill(vmStates[v.state]||v.state,error?'red':live?'green':'gray')}</div>
     ${pair([['vCPU',v.cpus+' 核'],['内存',v.memory+' MiB'],['磁盘',v.disks.filter(d=>!d.detached).length+' 块 · '+v.disks.filter(d=>!d.detached).reduce((sum,d)=>sum+d.size,0)+' GiB']])}
     <div class="space-between"><small>${v.iso?'已插入安装镜像':'光驱空置'}</small>
      <div class="toolbar">${tool('info','详情','info')}${v.iso?tool('disk','弹出镜像','eject'):''}</div></div>
     <div class="toolbar">
      ${off?action('启动','start','play','primary compact')+action('编辑硬件','edit','settings','compact')+tool('trash','删除虚拟机','delete'):''}
      ${live?action('图形控制台','console','vm','primary compact',demo()?'disabled title="演示环境无真实虚拟机"':'')+action('关机','shutdown','power','compact')+tool('restart','重启','reboot'):''}
      ${!off&&!error?tool('stop','强制关机','destroy'):''}
     </div>
     ${off?v.disks.filter(d=>d.detached).map(d=>`<div class="space-between"><small>硬盘 ${d.slot} · ${esc(poolLabel(d.pool))} · ${d.size} GiB · 已断开</small>${action('删除镜像','delete-disk','trash','flat compact',`data-slot="${d.slot}"`)}</div>`).join(''):''}
     </article>`
   }).join('')}</div>`:empty('还没有虚拟机','vm','先用文件管理上传已验证来源的安装 ISO，再创建虚拟机。')}
   ${hint('安装时从虚拟光驱引导。启动后打开图形控制台，完成系统安装并弹出镜像。关机后可以编辑硬件或添加硬盘。虚拟磁盘与共享文件分开存放。')}
   </div>`)
 }
 const edit=async(existing,path)=>{
  const v=existing||{cpus:2,memory:2048,disks:[{size:32}],tablet:true,rng:true}
  const pools={local:'主机系统盘'}
  for(const p of (await hostInfo('inventory')).volumes||[])if(p.mounted&&!p.protection&&!p.identityIssue&&p.name!=='local')pools[p.name]=p.name
  const done=await dialog(existing?'编辑硬件':'安装虚拟机',vmEditor(v,path,pools,data.features.kvm),{
   wide:true,className:'vm-editor',ok:existing?'保存硬件':'创建并启动',progress:existing?'正在配置…':'校验并安装…',
   ready:form=>bindEditor(form,v,pools),submit:(x,_,form)=>{
    const hardware=readEditor(v,x,form)
    return existing?hostAction({op:'vm',name:v.name,action:'configure',hardware}):api('install',{path:x.path,vm:hardware})
   }
  })
  if(done)notice(existing?'硬件配置已保存':'虚拟机已启动')
  await load()
 }
 const run=async fn=>{
  if(busy)return
  busy=true
  try{
   if(pending)await pending
   if(!w.closed)return await fn()
  }finally{busy=false}
 }
 w.act=(act,b)=>run(async()=>{
  if(!w.body.contains(b))return notice('虚拟机状态已变化，请核对后再操作')
  if(act==='network')return networkSettings()
  if(act==='new')return edit()
  const v=data.vms[Number(b.closest('article').dataset.i)]
  if(act==='console'){
   await openVNC(v.name)
   if(!w.closed)await load()
   return
  }
  if(act==='info')return view('虚拟机详情',details(v))
  if(act==='edit')return edit(v)
  if(act==='delete-disk'){
   const slot=Number(b.dataset.slot),d=v.disks.find(d=>d.slot===slot)
   const result=await dialog('永久删除磁盘镜像',hint(`硬盘 ${slot} · ${poolLabel(d.pool)} · ${d.size} GiB。数据不可恢复，输入 DELETE ${v.name}/${slot} 确认。`,'danger')+field('确认短语','confirm','','text','required'),{
    danger:true,ok:'永久删除',submit:x=>hostAction({op:'vm',name:v.name,action:act,slot,revision:v.revision,token:v.uuid,confirm:x.confirm})
   })
   if(result){notice('已删除指定镜像');await load()}
   return
  }
  const del=act==='delete',danger=del||act==='destroy'
  const result=await dialog(verbs[act]+' · '+v.name,
   (del?hint(`将永久删除此虚拟机、全部 ${v.disks.length} 块磁盘（含已断开的镜像）及 ISO 副本。输入 DELETE ${v.name} 确认。`,'danger')+field('确认短语','confirm','','text','required'):
   hint(danger?'强制断电可能损坏系统和文件。':'确认要对 '+v.name+' 执行“'+verbs[act]+'”吗？',danger?'warning':'info')),
   {danger,ok:verbs[act],submit:x=>hostAction({op:'vm',name:v.name,action:act,confirm:x.confirm,revision:v.revision,token:v.uuid})})
  if(result){notice('请求已提交');await load()}
 })
 w.refresh=()=>busy?undefined:load()
 w.navigate=({path})=>run(()=>edit(null,path))
 // A guest can shut down from its own console or in response to ACPI.
 // Keep one request in flight at most and leave the idle session timer alone.
 w.repeat(()=>{
  if(busy||pending||!data?.vms?.length||$('dialog[open]'))return
  const active=data.vms.some(v=>v.state!=='shut off')
  if(performance.now()-lastRead>=(active?5000:30000))return load(true)
 },3000)
 await load()
 if(params.path)await w.navigate(params)
}
