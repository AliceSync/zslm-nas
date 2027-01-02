import {editPlacement} from './placement.js'
import {mountList} from './pages.js'
import {installFeature} from './feature-packages.js'
import {prompts,$,$$,state,api,demo,hostInfo,hostAction,action,field,select,check,hint,bytes,esc,empty,pill,pre,notice,openApp,loading,formTabs,formNav,date,poolTitle,appLocations} from './core.js'
import {routeLabel} from './network.js'

const sections={containers:'容器',images:'镜像',jobs:'下载任务',volumes:'专属卷',registries:'仓库与代理',library:'运行库'}
const states={created:'待启动',running:'运行中',paused:'已暂停',restarting:'重启中',exited:'已停止',missing:'记录待核对',dead:'已终止'}
const verbs={'auto-on':'开机启动','auto-off':'取消自启',start:'启动',stop:'停止',pause:'暂停',unpause:'恢复',restart:'重启',remove:'移除容器',forget:'清除失效记录',purge:'删除专属卷','remove-image':'移除镜像',cancel:'取消下载'}
const stages={prepare:'准备中',fetch:'下载中',verify:'核对清单',import:'导入引擎',done:'已完成',failed:'失败',canceled:'已取消'}
const id=v=>v.replace(/^sha256:/,'').slice(0,12)
const short=(text,name,key,glyph='',kind='')=>action(text,name,glyph,'compact '+kind,`data-id="${esc(key)}"`)
const runButton=(name,key,glyph='',kind='')=>short(verbs[name],name,key,glyph,kind)
const lines=(label,name,tip,initial='')=>`<label class="field"><span>${esc(label)}</span><textarea maxlength="12288" spellcheck="false" rows="3" name="${name}" placeholder="${esc(tip)}">${esc(initial)}</textarea></label>`
const split=value=>value.split('\n').map(v=>v.trim()).filter(Boolean)
const choices=values=>Object.fromEntries(values.map(v=>[v,v]))
const caption=im=>im.tags?.filter(t=>!t.startsWith('<none>')).join(' · ')||'未标记 · '+id(im.id)
const row=(title,details,ops='',status='')=>`<section class="card stack"><div class="space-between wrap"><div class="line wrap"><strong class="selectable docker-ref">${esc(title)}</strong>${status}</div><div class="toolbar wrap">${ops}</div></div>${details}</section>`
const note=text=>`<small class="selectable docker-ref">${esc(text)}</small>`

export async function docker(w,params={}){
 const {dialog,view}=prompts(w),libraryPage={},pages={}
 let pendingList,reading=false,preparing=0
 let d,space,current=params.tab==='library'?'library':'containers',route='读取中',seq=0,busy=false
 if(state.me.remote||!state.me.managed){w.html(`<div class="page">${hint('请在已接管的 NAS 本地管理入口使用 Docker。')}</div>`);return}
 const submit=(action,docker={})=>hostAction({op:'docker',action,docker,token:d.token})
 function cards(items,label,search,render){
  if(!items.length)return ''
  pendingList={items,label,search,render,size:8,state:pages[current]??={}}
  return '<div class="stack" data-docker-list></div>'
 }
 const containers=()=>cards(d.containers,'搜索容器、镜像或卷',c=>[c.name,c.image,states[c.state],...(c.mounts||[]).map(m=>poolTitle(m.pool)+' '+m.name)].join(' '),c=>{
  const on=c.state==='running',paused=c.state==='paused',missing=c.state==='missing'
  const keys=missing?['forget']:on?['pause','restart','stop']:paused?['unpause','stop']:['start','remove']
  const buttons=c.managed?keys.map(k=>runButton(k,c.id,k==='start'?'play':'',k==='remove'||k==='forget'?'danger':k==='start'?'primary':'')).join('')+(missing?'':short('日志','logs',c.id,'log')+(on?short('资源','stats',c.id,'activity'):'')+runButton(c.auto?'auto-off':'auto-on',c.id,'')):''
  const image=d.images.find(im=>im.id===c.image)
  const mounts=(c.mounts||[]).map(m=>note(`${poolTitle(m.pool)} / ${m.name}  →  ${m.target} · ${m.readOnly?'只读':'读写'}`)).join('')
  const ports=(c.ports||[]).map(p=>note(`${p.lan?'全部 IPv4':'本机'} · ${p.host} → ${p.guest}/${p.protocol}`)).join('')
  const limits=c.managed&&!missing?note(`${c.cpu} CPU · ${c.memory} MiB · ${c.network==='none'?'无网络':'Docker 网桥'} · ${c.auto?'开机自启':'手动启动'}`):''
  return row(c.name,note((image?caption(image):id(c.image))+' · '+(c.status||id(c.id)))+limits+mounts+ports,buttons,pill((states[c.state]||c.state)+(c.managed?'':' · 外部只读'),on?'green':missing?'red':'gray'))
 })||empty('没有容器','docker','先拉取可信镜像，再从镜像页创建容器。')
 const images=()=>cards(d.images,'搜索镜像名称或 ID',im=>caption(im)+' '+im.id,im=>row(caption(im),note(`${id(im.id)} · ${bytes(im.bytes)} · ${date(im.created?new Date(im.created*1000).toISOString():'')}`),
 short('创建容器','create',im.id,'plus','primary')+short('详情','inspect',im.id,'info')+(im.inUse?'':runButton('remove-image',im.id,'trash','danger')),im.inUse?pill('使用中'):''))||empty('本机没有镜像','docker','选择仓库，输入镜像路径与标签。下载后不会自动运行。')
 const jobs=()=>cards(d.jobs,'搜索下载任务',v=>v.ref+' '+stages[v.stage],v=>row(v.ref,note(`${date(v.started)} · 存档 ${bytes(v.bytes)}${v.finished?' · '+date(v.finished):''}`)+(v.message?hint(v.message,'warning'):''),
 v.active&&v.stage!=='import'?runButton('cancel',v.id,'stop'):v.stage==='failed'?action('服务日志','journal','log','compact'):'',pill(stages[v.stage]||v.stage,v.active?'blue':v.stage==='failed'?'red':v.stage==='done'?'green':'gray')))||empty('本次服务启动后没有下载记录','download')
 const volumes=()=>hint('专属卷位于所选存储池的独立目录，随容器移除而保留。相同 UID 的新容器可复用空闲卷。关联期间禁止卸载该池。')+
 (cards(d.volumes,'搜索存储池、卷名、UID 或容器',v=>[poolTitle(v.pool),v.name,v.uid,v.inUse].join(' '),v=>row(poolTitle(v.pool)+' / '+v.name,note('UID '+v.uid),v.inUse?'':runButton('purge',v.pool+'/'+v.name,'trash','danger'),pill(v.inUse?'关联 '+v.inUse:'空闲',v.inUse?'green':'gray')))||empty('暂无专属卷','storage','在创建容器时分配。'))
 const registries=()=>row('镜像下载代理',note(route),action('服务分流','route','network','compact'))+
 row('HTTPS 镜像仓库',d.sources.map((v,i)=>`<div class="net-row"><span class="docker-ref">${esc(v)}</span>${pill(i<d.locked?'内置':'自定义',i<d.locked?'blue':'green')}</div>`).join(''),action('管理自定义源','sources','edit','compact'))+
 hint('支持匿名读取和系统信任的 HTTPS 证书。地址可加端口。代理只作用于此处的镜像下载，容器内部网络单独配置。')
 function library(){
  const s=d.storage,canStart=!s.removing&&d.installed&&s.target&&(!s.pool||s.pool===s.target)&&(!s.ready||!d.running)
  const populated=d.images.length||d.containers.length||d.volumes.length
  const next=s.target?poolTitle(s.target):'未指定存储池'
  return row('目标库 · '+next,
   (s.target?note('/srv/zslm-nas/'+s.target+'/system/docker/'):'')+
   (s.warning?hint(s.warning,'warning'):'')+
   note('镜像、容器、运行数据与拉取缓存共用一个库。更换目标后，请先停用当前库，再启用目标库。切换不会迁移数据。'),
   action('数据位置','docker-pool','storage','compact')+(canStart?action('启用运行库','library-on','play','primary'):'')
  )+(s.pool?row('当前库 · '+poolTitle(s.pool),note(s.driver+(s.driver==='vfs'?' · 每层独立复制，需预留更多空间':'')+' · '+(d.running?'引擎运行中':'引擎未运行'))+(populated?note('容器 '+d.containers.length+' · 镜像 '+d.images.length+' · 专属卷 '+d.volumes.length+'。清空后可移除运行库。'):''),
   s.removing?action('继续移除空库','library-release','trash','compact danger'):action('停用并保留','library-off','stop','compact')+(s.ready&&d.running&&!populated?action('移除空库','library-release','trash','compact danger'):''),
   s.ready?pill('已挂载','green'):pill('不可用','red')):'')+
   ((s.libraries||[]).some(n=>n!==s.pool)?'<section class="card stack"><h3>已保留的库</h3><div data-parked class="stack"></div></section>':'')
 }
 function draw(){
  if(w.closed)return
  const active=d.jobs.some(v=>v.active),download=d.running&&d.fetch
  const top=`<div class="section-title"><div><h2>Docker</h2><small>${esc(d.running?'引擎 '+d.version+' · '+poolTitle(d.storage.pool)+(space.available!=null?' · 可分配 '+bytes(space.available):''):d.installed?'引擎未就绪':'未安装 Docker 引擎')}</small></div><div class="toolbar wrap">
  ${d.running&&d.images.length?action('创建容器','create','plus'):''}${download?action(active?'下载任务':'拉取镜像',active?'tasks':'pull','download','primary'):d.installed&&d.fetch?'':action('安装组件','install','download','primary')}
  </div></div>`
  const nav=`<div class="tabs">${Object.entries(sections).filter(([k])=>d.storage.ready||k==='library').map(([key,title])=>`<button data-act="section" data-tab="${key}" aria-pressed="${current===key}" class="${current===key?'active':''}">${title}${key==='jobs'&&active?' · 1':''}</button>`).join('')}</div>`
  const status=demo()?hint('演示数据，仅在内存中模拟 Docker 操作。'):d.notice?hint(d.notice,'warning'):''
  const scroll=w.body.scrollTop
  pendingList=null
  w.html(`<div class="page docker-view">${top}${nav}${status}${d.running||!d.storage.ready?'':action('引擎日志','engine-log','log','compact')}<div class="stack">${({containers,images,jobs,volumes,registries,library})[current]()}</div></div>`)
  if(pendingList)mountList($('[data-docker-list]',w.body),pendingList)
  const parked=$('[data-parked]',w.body)
  if(parked)mountList(parked,{items:d.storage.libraries.filter(n=>n!==d.storage.pool),size:8,label:'搜索存储池',state:libraryPage,search:poolTitle,render:n=>note(poolTitle(n))})
  w.body.scrollTop=scroll
 }
 const apply=result=>{
  if(w.closed)return
  if(d?.storage?.pool!==result.docker.storage?.pool)for(const k of Object.keys(pages))delete pages[k]
  d=result.docker;space=d.storage?.space||{}
  if(!d.storage?.ready)current='library'
  for(const k of ['containers','images','jobs','volumes','sources'])d[k]??=[]
  draw()
 }
 async function refresh(){
  const n=++seq
  reading=true
  try{
   const currentData=await hostInfo('docker')
   if(w.closed||n!==seq)return
   if(currentData.docker.storage?.busy){
    d=undefined
    if(++preparing<=30){
     w.html('<div class="empty" role="status"><span class="spin"></span>正在准备 Docker 运行库…</div>')
    }else{
     preparing=0
     w.html(`<div class="page">${hint('运行库仍在准备中，请稍后重试或查看日志。','warning')}${action('重试','retry','refresh')}${action('引擎日志','engine-log','log')}</div>`)
    }
    return
   }
   preparing=0
   apply(currentData)
   if(current==='registries'){
    try{route=routeLabel((await api('system')).settings,'docker')}catch{route='暂时无法读取代理'}
    if(n===seq&&current==='registries')draw()
   }
  }catch(e){
   if(n===seq&&!w.closed){
    preparing=0
    d=undefined
    w.html(`<div class="page">${hint(e.message,'warning')}${action('重试','retry','refresh')}</div>`)
   }
  }finally{if(n===seq)reading=false}
 }
 async function create(key){
  const im=d.images.find(v=>v.id===key)||d.images[0]
  if(!im)return
  const info=(await submit('inspect',{id:im.id})).docker.details
  const pools=appLocations((await hostInfo('inventory')).appStorage,d.pools||[],'docker')
  const disks=d.volumes.filter(v=>!v.inUse&&Object.hasOwn(pools,v.pool))
  const mount=(target='')=>`<div class="card stack" data-mount><div class="form-grid">${select('存储池','pool',pools,Object.keys(pools)[0],'required')}${field('新建或复用卷名','vol','','text','required maxlength="40" pattern="[a-z][a-z0-9\\-]{0,39}"')}</div>${field('容器内目标','target',target,'text','required placeholder="/data" maxlength="192"')}<div class="space-between">${check('只读（已有卷）','readOnly')}${action('移除','del','minus','compact')}</div></div>`
  const port=()=>`<div class="card stack" data-port><div class="form-grid">${field('主机端口','host','','number','required min=1024 max=65535')}${field('容器端口','guest','','number','required min=1 max=65535')}</div><div class="form-grid">${select('协议','protocol',{tcp:'TCP',udp:'UDP'})}${select('发布范围','lan',{no:'绑定 127.0.0.1',yes:'所有 IPv4 接口'})}</div>${action('移除','del','minus','compact')}</div>`
  const result=await dialog('创建容器',formNav({base:'基本信息',volume:'专属卷',network:'网络',env:'环境与参数'})+
   `<div data-fields="base" class="stack">${note(caption(im)+' · '+info.os+'/'+info.arch)}${field('容器名','name','','text','required maxlength="40" pattern="[a-z][a-z0-9\\-]{0,39}" placeholder="小写字母开头，允许数字和短横线"')}
    <div class="form-grid">${field('CPU 上限（核）','cpu','1','number','min=1 max=32 required')}${field('内存（MiB）','memory','512','number','min=64 max=65536 step=16 required')}</div>
    ${field('非特权 UID / GID','uid','65532','number','min=1000 max=65534 required')}
    ${hint('镜像必须支持非 root 和只读根文件系统。每个容器最多 256 个进程，/tmp 限 32 MiB。创建完成后需手动启动。')}
    ${check('我已核对镜像来源和运行权限','agree',false,'yes','required')}</div>
    <div data-fields="volume" class="stack">${disks.length?'<div class="stack"><strong>复用空闲卷</strong><div class="stack" data-idle></div></div>':''}
    ${d.pools?.length?hint('目标为容器内路径。镜像声明的每个卷都需要显式分配。')+`<div class="stack" data-mounts>${(info.mounts||[]).map(mount).join('')}</div>`+action('添加专属卷','mount','plus','compact'):hint('没有可用存储池。使用持久卷前请先创建或挂载存储池。','warning')}</div>
    <div data-fields="network" class="stack">${select('网络模式','network',{none:'无外部网络',bridge:'Docker 网桥'})}
     <div class="stack" data-net hidden>${hint('桥接容器可访问网络和局域网。Docker 转发流量可能绕过主机入站规则。绑定回环也不能保证旧版引擎对同网段隔离，敏感服务请勿发布。','warning')}
      ${info.ports?.length?note('镜像声明 · '+info.ports.join('，')):''}<div class="stack" data-ports></div>${action('映射端口','port','plus','compact')}
      ${check('允许网桥联网及上述端口发布','netConsent')}</div></div>
    <div data-fields="env" class="stack">${lines('环境变量 · 每行 NAME=value','env','LANG=C')}${lines('替换镜像默认参数 · 每行一个参数','args','留空沿用镜像默认值')}${hint('变量和参数会保存在 Docker 引擎中，请勿填写机密。')}</div>`,
   {ok:'创建',wide:true,ready:form=>{
    formTabs(form,'base')
    if(disks.length)mountList($('[data-idle]',form),{items:disks,size:4,label:'按池、卷名或 UID 查找',
     search:v=>[poolTitle(v.pool),v.name,v.uid].join(' '),
     render:(v,i)=>`<div class="space-between wrap"><span class="docker-ref">${esc(poolTitle(v.pool)+' / '+v.name+' · UID '+v.uid)}</span><button type="button" class="compact" data-reuse="${i}">填入</button></div>`})
    function reuse(i){
     const v=disks[i],rows=$$('[data-mount]',form)
     if(v.uid!==Number(form.elements.uid.value))return notice('请先将基本信息中的 UID 设为 '+v.uid)
     if(rows.some(r=>$('[name=pool]',r).value===v.pool&&$('[name=vol]',r).value===v.name))return notice('此卷已在列表中')
     let row=rows.find(r=>!$('[name=vol]',r).value)
     if(!row){
      if(rows.length>=8)return notice('每个容器最多使用 8 个卷')
      const area=$('[data-mounts]',form)
      area.insertAdjacentHTML('beforeend',mount())
      row=area.lastElementChild
     }
     $('[name=pool]',row).value=v.pool
     $('[name=vol]',row).value=v.name
     $('[name=target]',row).focus()
    }
    form.elements.network.onchange=()=>{
     const section=$('[data-net]',form)
     section.hidden=form.elements.network.value!=='bridge'
     for(const el of $$('input,select',section))el.disabled=section.hidden
    }
    form.addEventListener('click',ev=>{
     const picked=ev.target.closest('[data-reuse]')
     if(picked)return reuse(Number(picked.dataset.reuse))
     const op=ev.target.closest('[data-act]')?.dataset.act
     if(op==='mount'&&$$('[data-mount]',form).length<8)$('[data-mounts]',form).insertAdjacentHTML('beforeend',mount())
     if(op==='port'&&$$('[data-port]',form).length<12)$('[data-ports]',form).insertAdjacentHTML('beforeend',port())
     if(op==='del')ev.target.closest('[data-mount],[data-port]')?.remove()
    })
   },submit:(x,all,form)=>{
    if(x.network==='bridge'&&!x.netConsent)throw Error('请在网络页确认网桥权限')
    const mounts=$$('[data-mount]',form).map(el=>({pool:$('[name=pool]',el).value,name:$('[name=vol]',el).value,target:$('[name=target]',el).value,readOnly:$('[name=readOnly]',el).checked}))
    const ports=x.network==='none'?[]:$$('[data-port]',form).map(el=>({host:Number($('[name=host]',el).value),guest:Number($('[name=guest]',el).value),protocol:$('[name=protocol]',el).value,lan:$('[name=lan]',el).value==='yes'}))
    return submit('create',{create:{name:x.name,image:im.id,cpu:+x.cpu,memory:+x.memory,uid:+x.uid,network:x.network,ports,mounts,args:split(x.args),env:split(x.env)}})
   }})
  if(result){current='containers';delete pages.containers;apply(result);notice('容器已创建')}
 }
 async function stats(id){
  let stop=false,timer
  const sample=async form=>{
   const host=$('[data-docker-sample]',form)
   try{
    const q=(await submit('stats',{id})).docker.usage
    if(!q||stop||!host.isConnected)return
    const metric=(name,value)=>`<div class="net-row"><span>${esc(name)}</span><strong>${esc(value)}</strong></div>`
    host.innerHTML=metric('采样时间',date(q.at))+metric('CPU · 每核 100%',q.cpuKnown?q.cpu.toFixed(2)+'%':'暂无可比较样本')+
     metric('内存（含缓存）',bytes(q.used)+' / '+bytes(q.limit))+metric('进程和线程',q.pids)+
     metric('累计接收 / 发送',bytes(q.received)+' / '+bytes(q.sent))
    timer=setTimeout(()=>{if(!stop&&host.isConnected)sample(form)},5000)
   }catch(e){if(!stop&&host.isConnected)host.innerHTML=hint(e.message,'warning')}
  }
  try{
   await view('资源监控 · '+(d.containers.find(v=>v.id===id)?.name||''),`<div class="stack" data-docker-sample>${loading()}</div>`+
    hint('每次采样完成后等待 5 秒再刷新，关闭此页停止采样。'),{ready:sample})
  }finally{stop=true;clearTimeout(timer)}
 }
 w.navigate=async({tab})=>{if(!busy&&Object.hasOwn(sections,tab)){current=tab;await refresh()}}
 w.refresh=refresh
 w.act=async(act,b)=>{
  if(busy)return
  if(act==='retry')return refresh()
  if(act==='engine-log')return openApp('events',{tab:'journal',unit:'docker.service'})
  if(!d)return
  if(act==='tasks'||act==='section'){
   current=act==='tasks'?'jobs':b.dataset.tab
   draw();if(current==='registries')await refresh()
   return
  }
  if(act==='journal')return openApp('events',{tab:'journal',unit:'zslm-nas-pull.service'})
  if(act==='install')return installFeature(w,'docker',refresh)
  if(act==='route')return openApp('system',{tab:'routes',preset:'docker'})
  busy=true;seq++;reading=false
  try{
   let key=b.dataset.id,result
   if(act==='docker-pool'){
    if(await editPlacement(w,'docker'))await refresh()
    return
   }
   if(['library-on','library-off','library-release'].includes(act)){
    const s=d.storage,name=act==='library-on'?s.target:s.pool,discard=act==='library-release'
    const applyChange=()=>hostAction({op:'docker',action:act,name,token:s.token,confirm:discard?'RELEASE '+name:''})
    try{
     result=act==='library-on'?await applyChange():await dialog(discard?'移除空库':'停用运行库',
      note(poolTitle(name))+hint(discard?'将永久移除此库的引擎数据和缓存。须先清空所有容器、镜像及专属卷。':'请先停止容器和下载任务。停用后保留原池数据，可再次启用。','warning')+
      (discard?check('已核对存储池并确认移除空库','discard',false,'yes','required'):''),
      {ok:discard?'移除空库':'停用并保留',danger:discard,submit:applyChange})
     if(result){apply(result);notice(act==='library-on'?'已启用运行库':discard?'已移除空库':'已停用，数据保留在原池')}
    }catch(e){await refresh();throw e}
    return
   }
   if(act==='create'){
    if(!key){
     const pick=await dialog('选择镜像',select('本机镜像','image',Object.fromEntries(d.images.map(im=>[im.id,caption(im)]))),{ok:'下一步'})
     if(!pick)return
     key=pick.image
    }
    return await create(key)
   }
   if(act==='inspect'){
    const im=d.images.find(v=>v.id===key)
    const info=(await submit('inspect',{id:key})).docker.details
    return await view('镜像详情',pre([caption(im),key,...im.digests||[],info.os+'/'+info.arch,'卷 · '+(info.mounts?.join(', ')||'—'),'端口 · '+(info.ports?.join(', ')||'—')].join('\n')))
   }
   if(act==='stats')return await stats(key)
   if(act==='logs')return await view('最近 160 行',pre((await submit('logs',{id:key})).docker.logs||'暂无日志'),{wide:true})
   if(act==='sources'){
    result=await dialog('自定义仓库',lines('每行一个 HTTPS 仓库主机，最多 16 项','sources','registry.example.org:5000',d.sources.slice(d.locked).join('\n'))+hint('仅添加可信仓库。不接受 HTTP、路径或 URL 中的凭据，内网地址须显式添加。'),{ok:'保存',submit:x=>submit('sources',{sources:split(x.sources)})})
   }else if(act==='pull'){
    result=await dialog('拉取镜像',select('仓库','registry',choices(d.sources))+field('镜像路径','repository','','text','placeholder="例如 library/debian" required maxlength="190"')+field('版本标签','tag','','text','required placeholder="例如 trixie" maxlength="128"')+field('固定镜像摘要（可选）','digest','','text','placeholder="sha256:…" maxlength=71')+hint('指定摘要时按摘要下载，标签用于本机命名。相同标签会指向新镜像，已创建的容器保持原镜像。只使用可信发行者的镜像。','warning'),
     {ok:'开始下载',submit:x=>submit('pull',{registry:x.registry,repository:x.repository.trim(),tag:x.tag.trim(),digest:x.digest.trim()})})
    if(result)current='jobs'
   }else if(Object.hasOwn(verbs,act)){
    const label=d.containers.find(v=>v.id===key)?.name||d.images.find(v=>v.id===key)?.tags?.join(' · ')||key
    const warning={'auto-on':'下次开机由 NAS 核对专属卷、端口和隔离设置后启动。手动停止只影响本次启动，停用 Docker 服务时跳过。',purge:'将永久删除此卷中的全部数据，无法恢复。',remove:'将移除容器及其可写状态，保留所有专属卷。',forget:'引擎中已无对应容器。仅清除 NAS 记录，保留专属卷。','remove-image':'仅移除未使用的本地镜像。',cancel:'停止未完成的传输并清理暂存文件。',stop:'将中断该容器正在提供的服务。',restart:'服务会短暂中断。'}[act]
    result=warning?await dialog(verbs[act],note(label)+hint(warning,'warning')+(act==='purge'?check('已备份并确认永久删除','discard',false,'yes','required'):''),{ok:verbs[act],danger:act!=='auto-on',submit:()=>submit(act,{id:key})}):await submit(act,{id:key})
   }
   if(result){apply(result);notice(act==='pull'?'已加入下载任务':'已提交并刷新')}
  }finally{busy=false}
 }
 w.repeat(async()=>{if(!busy&&!reading&&!w.layers.length&&!$('.window-list-bar input:focus',w.body)&&(preparing||d?.jobs.some(v=>v.active)))await refresh()},3000)
 w.html(loading())
 await refresh()
}
