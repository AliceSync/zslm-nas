import {editPlacement} from './placement.js'
import {installFeature} from './feature-packages.js'
import {state,prompts,$,$$,demo,api,hostInfo,hostAction,tile,esc,action,tool,pill,badge,hint,empty,field,select,check,notice,paths,poolTitle,appLocations} from './core.js'
import {pathField,bindPaths} from './files.js'
import {openVNC} from './console.js'
import {networkSettings,connection,adapterPane,bindAdapters,readAdapters,linkDetails} from './vm-networks.js'
const {dialog,view}=prompts('vm')

const pair=arr=>`<div class="metric-pair">${arr.map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>`
const title=(name,desc,buttons='')=>`<div class="section-title"><div><h2>${esc(name)}</h2><small>${esc(desc)}</small></div><div class="toolbar">${buttons}</div></div>`
const warningDemo=text=>demo()?hint(text||'本机演示使用模拟状态，操作不会改变真实系统。'):''
const keyValues=rows=>`<dl class="kv">${rows.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`
const vmStates={running:'运行中','shut off':'已关机',paused:'已暂停',blocked:'阻塞',crashed:'异常',unknown:'身份或服务异常',idle:'空闲'}
const verbs={start:'启动',shutdown:'关机',reboot:'重启',destroy:'强制关机',eject:'弹出镜像',delete:'删除'}
const buses={virtio:'VirtIO 块设备',sata:'SATA',scsi:'VirtIO SCSI'}
const formats={raw:'RAW · 预留容量',qcow2:'QCOW2 · 按需增长'}
const caching={none:'直通 · none',directsync:'同步 · directsync',writethrough:'写穿 · writethrough',writeback:'写回 · writeback'}
const videos={vga:'标准 VGA',virtio:'VirtIO GPU',qxl:'QXL'}
const cpuModels={default:'虚拟机默认', 'host-model':'主机近似', 'host-passthrough':'主机直通'}
const poolLabel=p=>p?poolTitle(p):'未选择'
const boots={disk:'先硬盘，后光驱',cdrom:'先光驱，后硬盘',network:'先网络，后硬盘和光驱'}
const ioTypes={'':'自动',threads:'线程池',native:'原生异步',io_uring:'io_uring'}
const diskTitle=(d,i)=>d.slot?'硬盘 '+d.slot:i?'新数据盘':'虚拟机系统盘'
function diskPath(v,d){
 if(!d.pool)return '请先选择存储池'
 const base='/srv/zslm-nas/'+d.pool+'/system/vm/'+(v.uuid||'〈自动分配的虚拟机 ID〉')
 return base+'/'+(d.image||(d.slot?'disk-'+String(d.slot).padStart(2,'0'):'〈自动编号〉'))+'.'+(d.format||'qcow2')
}
function driveCard(d,i,pools){
 const boot=i===0,fixed=!!d.slot
 const removal=boot?badge('启动盘'):fixed?check('断开并保留镜像','detach'+i,d.detached):tool('close','移除新磁盘','remove-disk')
 const summary=fixed?`${poolLabel(d.pool)} · ${d.size} GiB · ${d.format.toUpperCase()}`:''
 return `<div class="card stack vm-disk" data-disk="${i}">
   <div class="space-between"><div><strong>${diskTitle(d,i)}</strong> <small>${esc(summary)}</small></div>${removal}</div>
   ${!fixed?`<div class="vm-locations">${select('存储位置','pool'+i,pools,d.pool??Object.keys(pools)[0],'required')}
    ${field('容量 GiB',i?'size'+i:'disk',d.size||8,'number',`min="${boot?4:1}" max="4096" required`)}
    ${select('格式','format'+i,formats,d.format||'qcow2')}</div>
    ${field('相对路径与文件名（可选，自动添加扩展名）','image'+i,d.image||'','text','placeholder="例如 研发/数据库/数据盘" maxlength="256"')}
    <small>在此虚拟机的专用目录内创建。最多四级子目录，可用中英文、数字、空格、短横线和下划线。</small>`:''}
   <small class="vm-path selectable" data-target></small>
   <div class="form-grid pair">${select('硬盘总线','bus'+i,buses,d.bus||'virtio')}${select('缓存策略','cache'+i,caching,d.cache||'none')}
   ${select('I/O 模式','io'+i,ioTypes,d.io||'')}${field('读写合计 MiB/s · 0 不限速','limit'+i,d.limitMiB||0,'number','min="0" max="16384"')}</div>
   <div class="toolbar">${check('TRIM 空间回收','discard'+i,d.discard)}${!boot?check('只读数据盘','readOnly'+i,d.readOnly):''}</div>
 </div>`
}
function vmEditor(v,path,pools,features,set){
 const editing=!!v.uuid
 const boot=editing?`<div class="line">${tile('vm',38)}<div><strong>${esc(v.name)}</strong><small> · 已关机 · 配置 ${v.revision}</small></div></div>`:
   field('名称','name','','text','required placeholder="debian-lab" pattern="[a-z][a-z0-9_\\-]{0,30}"')+
   pathField('ISO 9660 安装镜像（最大 16 GiB）','path',path||'','iso')
 const pages={basic:'基本信息',cpu:'处理器与外设',drives:'虚拟磁盘',network:'网卡'}
 const fw={bios:'传统 BIOS'}
 if(features.uefi||v.firmware==='uefi')fw.uefi='UEFI · OVMF'
 return `<div class="tabs vm-pages" aria-label="虚拟硬件">${Object.entries(pages).map(([k,t])=>`<button type="button" data-vtab="${k}">${t}</button>`).join('')}</div>
  <div class="stack" data-vpage="basic">${boot}
   <div class="form-grid pair">${field('vCPU 数量','cpus',v.cpus,'number','min="1" max="32" required')}${field('内存 MiB','memory',v.memory,'number','min="512" max="131072" required')}
   ${select('固件 · 创建后固定','firmware',fw,v.firmware||'bios',editing?'disabled':'')}
   ${select('启动顺序','boot',boots,v.boot||'disk')}</div>
   ${editing?check('装入原安装镜像','iso',v.iso):hint('请使用可信安装镜像。光盘副本与第一块虚拟盘存入同一池，每个池须另留 1 GiB。')}
   ${!features.uefi&&!editing?hint('如需 UEFI，请先在虚拟机首页安装 UEFI 固件。'):''}
   <div class="space-between"><small data-disk-summary></small>${action('配置硬盘','goto-drives','disk','compact tint')}</div>
  </div>
  <div class="stack" data-vpage="cpu" hidden>
   <div class="vm-resources">${select('CPU 模式','cpuModel',(editing?v.engine==='kvm':features.kvm)?cpuModels:{default:cpuModels.default},v.cpuModel||'default')}
    ${field('插槽数','sockets',v.sockets||1,'number','required min="1" max="8"')}${select('每核线程数','threads',{1:'1',2:'2'},String(v.threads||1))}</div>
   <small data-topology></small>
   <div class="form-grid pair">${select('显示驱动','video',videos,v.video||'vga')}
    ${select('硬件时钟','clock',{utc:'UTC · Linux 常用',localtime:'本地时间 · Windows 常用'},v.clock||'utc')}
    ${select('USB 控制器','usb',{default:'自动','qemu-xhci':'USB 3 · xHCI',none:'停用'},v.usb||'default')}</div>
   <div class="toolbar">${check('USB 数位板','tablet',v.tablet)}${check('随机数设备','rng',v.rng)}${check('串口','serial',v.serial)}
   ${check('客户机代理通道','agent',v.agent)}${check('内存回收驱动','balloon',v.balloon)}</div>
   ${hint('内存回收驱动（VirtIO Balloon，俗称内存气球）让主机能向客户机请求归还内存。需要客户机驱动，不会自动调整分配上限。代理通道需要客户机安装 QEMU Guest Agent。')}
  </div>
  <div class="stack" data-vpage="drives" hidden>
   <div class="space-between"><strong>虚拟磁盘 <small data-drive-count></small></strong>${action('添加硬盘','add-disk','plus','compact')}</div>
   <div class="tabs" data-slots></div>
   <div class="stack" data-drives>${v.disks.map((d,i)=>driveCard(d,i,pools)).join('')}</div>
   <small>${editing?'切换总线前请确认客户机已有驱动。断开的镜像仍占用原池。':'按需增长的镜像需要持续监控剩余空间。'}TRIM 仅适用于可写 QCOW2。原生异步 I/O 需要直通或同步缓存。</small>
  </div>
  ${adapterPane(v,set)}`
}
function bindEditor(form,v,pools,set){
 bindAdapters(form,v,set)
 bindPaths(form)
 const drives=$('[data-drives]',form),add=$('[data-act=add-disk]',form),fields=form.elements
 let serial=v.disks.length,slot='0'
 function page(tab){
  for(const item of $$('[data-vpage]',form))item.hidden=item.dataset.vpage!==tab
  for(const b of $$('[data-vtab]',form)){
   const active=b.dataset.vtab===tab
   b.classList.toggle('active',active);b.setAttribute('aria-pressed',String(active))
  }
  $('section',form).scrollTop=0
 }
 function display(index){
  slot=String(index)
  for(const r of $$('[data-disk]',drives))r.hidden=r.dataset.disk!==slot
  for(const b of $$('[data-slot]',form))b.classList.toggle('active',b.dataset.slot===slot)
 }
 const val=k=>fields.namedItem(k)?.value||''
 function update(){
  let total=0
  for(const row of $$('[data-disk]',drives)){
   const i=Number(row.dataset.disk)
   const d=v.disks[i]?.slot?v.disks[i]:{pool:val('pool'+i),image:val('image'+i),format:val('format'+i),size:Number(val(i?'size'+i:'disk'))}
   if(!fields.namedItem('detach'+i)?.checked)total+=d.size
   $('[data-target]',row).textContent=diskPath({...v,name:v.name||val('name')},d)
   const read=fields.namedItem('readOnly'+i)
   if(read){read.disabled=val('bus'+i)==='sata';if(read.disabled)read.checked=false}
   const discard=fields.namedItem('discard'+i)
   discard.disabled=d.format!=='qcow2'||read?.checked===true
   if(discard.disabled)discard.checked=false
  }
  const s=+val('sockets'),t=+val('threads'),cores=+val('cpus')/s/t
  $('[data-topology]',form).textContent=Number.isInteger(cores)&&cores>0?`${s} 个插槽 × ${cores} 核 × ${t} 线程 = ${s*cores*t} vCPU`:'请调整 vCPU 数量或插槽、线程数以分配完整的物理核。'
  $('[data-disk-summary]',form).textContent='已连接硬盘 · '+total+' GiB'
  fields.tablet.disabled=val('usb')==='none'
  if(fields.tablet.disabled)fields.tablet.checked=false
 }
 function recount(){
  const rows=$$('[data-disk]',drives),count=rows.length
  add.disabled=count>=8
  $('[data-drive-count]',form).textContent=count+' / 8'
  $('[data-slots]',form).innerHTML=rows.map((r,n)=>`<button type="button" data-slot="${r.dataset.disk}">${n?'硬盘 '+(v.disks[Number(r.dataset.disk)]?.slot||('＋'+n)):'系统盘'}</button>`).join('')
  display(rows.some(r=>r.dataset.disk===slot)?slot:rows.at(-1).dataset.disk)
  update()
 }
 for(const b of $$('[data-vtab]',form))b.onclick=()=>page(b.dataset.vtab)
 $('[data-act=goto-drives]',form).onclick=()=>page('drives')
 $('[data-slots]',form).onclick=e=>{if(e.target.dataset.slot)display(e.target.dataset.slot)}
 form.addEventListener('input',update)
 form.addEventListener('change',update)
 form.addEventListener('invalid',e=>{
  const pane=e.target.closest('[data-vpage]'),row=e.target.closest('[data-disk]')
  if(pane&&form.querySelector(':invalid')===e.target){page(pane.dataset.vpage);if(row)display(row.dataset.disk)}
 },true)
 add.onclick=()=>{
  if(drives.childElementCount>=8)return
  slot=String(serial)
  drives.insertAdjacentHTML('beforeend',driveCard({},serial++,pools))
  recount()
 }
 drives.onclick=e=>{
  const b=e.target.closest('[data-act=remove-disk]')
  if(b){b.closest('[data-disk]').remove();recount()}
 }
 page('basic');recount()
}
function readEditor(v,x,form){
 const disks=$$('[data-disk]',form).map(row=>{
  const i=Number(row.dataset.disk),existing=v.disks[i]?.slot?v.disks[i]:null
  return {
   ...(existing||{pool:x['pool'+i],size:Number(x[i?'size'+i:'disk']),format:x['format'+i],image:x['image'+i]||''}),
   bus:x['bus'+i],cache:x['cache'+i],detached:!!x['detach'+i],discard:!!x['discard'+i],
   io:x['io'+i],limitMiB:Number(x['limit'+i]||0),readOnly:!!x['readOnly'+i]
  }
 })
 return {name:v.name||x.name,uuid:v.uuid,revision:v.revision,cpus:Number(x.cpus),memory:Number(x.memory),disks,...readAdapters(x,form),
  sockets:+x.sockets,threads:+x.threads,agent:!!x.agent,serial:!!x.serial,clock:x.clock,boot:x.boot,usb:x.usb,firmware:v.uuid?v.firmware:x.firmware,
  video:x.video,cpuModel:x.cpuModel,tablet:!!x.tablet,rng:!!x.rng,balloon:!!x.balloon,iso:!v.uuid||!!x.iso}
}
function details(v){
 return keyValues([['名称',v.name],['UUID',v.uuid],['引擎',v.engine],['固件',v.firmware==='uefi'?'UEFI':'BIOS'],['启动顺序',boots[v.boot||'disk']],['CPU 模式',cpuModels[v.cpuModel]],['拓扑',`${v.sockets||1} 插槽 · ${v.threads||1} 线程/核`],['视频',videos[v.video]],['网络',v.network?connection(v.link):'无网卡']])+linkDetails(v)+
 v.disks.map(d=>`<div class="card stack"><div class="space-between"><strong>硬盘 ${d.slot} · ${esc(poolLabel(d.pool))} · ${d.size} GiB</strong>${d.detached?badge('已断开','gray'):badge('已连接','green')}</div>
  <small class="vm-path selectable">${esc(diskPath(v,d))}</small>
  <small>${esc(d.format.toUpperCase())} · ${esc(buses[d.bus])} · ${esc(caching[d.cache])} · ${esc(ioTypes[d.io||''])}${d.discard?' · TRIM':''}${d.limitMiB?' · '+d.limitMiB+' MiB/s':''}${d.readOnly?' · 只读':''}</small></div>`).join('')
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
  const missing=features.libvirt?[['uefi','ovmf','UEFI 固件'],['passt','passt','端口映射组件'],['dhcp','dhcp','DHCP 组件']].filter(([k])=>features[k]===false||k==='uefi'&&!features[k]):[['','vm','虚拟机组件']]
  w.html(`<div class="page">${title('虚拟机',features.kvm?'QEMU / KVM · 硬件加速':'QEMU · 软件模拟',action('默认存储池','vm-placement','disk','compact')+(features.libvirt?action('虚拟网络','network','network'):'')+action('安装虚拟机','new','plus','primary',features.libvirt?'':'disabled'))}
   ${!features.libvirt?hint('主机未安装 libvirt 和 QEMU 组件，暂时无法创建虚拟机。','warning'):warningDemo('演示使用模拟硬件和存储池。图形安装控制台需在正式主机使用。')}
   ${state.me.managed&&missing.length?`<div class="toolbar wrap">${missing.map(([,id,name])=>action('安装'+name,'vmFeature','plus','compact',`data-feature="${id}"`)).join('')}</div>`:''}
   ${vms.length?`<div class="grid2">${vms.map((v,i)=>{
    const live=v.state==='running',off=v.state==='shut off',error=v.state==='unknown'
    return `<article class="card stack" data-i="${i}">
     <div class="line">${tile('vm',44)}<div class="stack-info grow"><strong>${esc(v.name)}</strong><small>${esc(v.engine.toUpperCase())} · ${v.network?esc(connection(v.link)):'无网卡'}</small></div>
      ${pill(vmStates[v.state]||v.state,error?'red':live?'green':'gray')}</div>
     ${pair([['vCPU',v.cpus+' 核'],['内存',v.memory+' MiB'],['磁盘',v.disks.filter(d=>!d.detached).length+' 块 · '+v.disks.filter(d=>!d.detached).reduce((sum,d)=>sum+d.size,0)+' GiB']])}
     <div class="space-between"><small>${v.iso?'已插入安装镜像':'光驱空置'}</small>
      <div class="toolbar">${tool('info','详情','info')}${v.iso?tool('disk','弹出镜像','eject'):''}</div></div>
     <div class="toolbar">
      ${off?action('启动','start','play','primary compact')+action('编辑硬件','edit','settings','compact')+tool('trash','删除虚拟机','delete'):''}
      ${live?action('图形控制台','console','vm','primary compact')+action('关机','shutdown','power','compact')+tool('restart','重启','reboot'):''}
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
  const inv=await hostInfo('inventory')
  const pools=appLocations(inv.appStorage,(inv.volumes||[]).filter(p=>p.mounted&&!p.protection&&!p.identityIssue&&p.name!=='local').map(p=>p.name),'vm')
  if(!existing&&!Object.keys(pools).some(Boolean))throw Error('请先创建或挂载存储池，再安装虚拟机')
  const {vmNets:set}=await hostInfo('vm-networks')
  if(w.closed)return
  const done=await dialog(existing?'编辑硬件':'安装虚拟机',vmEditor(v,path,pools,data.features,set),{
   wide:true,className:'vm-editor',ok:existing?'保存硬件':'创建并启动',progress:existing?'正在配置…':'校验并安装…',
   ready:form=>bindEditor(form,v,pools,set),submit:(x,_,form)=>{
    const hardware=readEditor(v,x,form)
    if(hardware.disks.some(d=>!d.slot))hardware.allocation=inv.appStorage?.token
    return existing?hostAction({op:'vm',name:v.name,action:'configure',hardware}):api('install',{path:x.path,vm:hardware})
   }
  })
  // Cancelling the editor changed nothing. Release the action guard
  // immediately so a subsequent click cannot be swallowed by a reload.
  if(done){notice(existing?'硬件配置已保存':'虚拟机已启动');await load()}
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
  if(act==='vm-placement')return editPlacement(w,'vm')
  if(!w.body.contains(b))return notice('虚拟机状态已变化，请核对后再操作')
  if(act==='vmFeature')return installFeature(w,b.dataset.feature,load)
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
  if(busy||pending||!data?.vms?.length||w.layers.length)return
  const active=data.vms.some(v=>v.state!=='shut off')
  if(performance.now()-lastRead>=(active?5000:30000))return load(true)
 },3000)
 await load()
 if(params.path)await w.navigate(params)
}
