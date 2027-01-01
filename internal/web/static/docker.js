import {prompts,$,$$,state,api,demo,hostInfo,hostAction,action,field,select,check,hint,bytes,esc,empty,pill,pre,notice,openApp,loading,formTabs,formNav,date} from './core.js'
import {routeLabel} from './network.js'

const sections={containers:'容器',images:'镜像',jobs:'下载任务',volumes:'专属卷',registries:'仓库与代理'}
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

export async function docker(w){
 const {dialog,view}=prompts(w)
 let d,space,current='containers',route='读取中',seq=0,busy=false
 if(state.me.remote||!state.me.managed){w.html(`<div class="page">${hint('请在已接管的 NAS 本地管理入口使用 Docker。')}</div>`);return}
 const submit=(action,docker={})=>hostAction({op:'docker',action,docker,token:d.token})
 const containers=()=>d.containers.map(c=>{
  const on=c.state==='running',paused=c.state==='paused',missing=c.state==='missing'
  const keys=missing?['forget']:on?['pause','restart','stop']:paused?['unpause','stop']:['start','remove']
  const buttons=c.managed?keys.map(k=>runButton(k,c.id,k==='start'?'play':'',k==='remove'||k==='forget'?'danger':k==='start'?'primary':'')).join('')+(missing?'':short('日志','logs',c.id,'log')+(on?short('资源','stats',c.id,'activity'):'')+runButton(c.auto?'auto-off':'auto-on',c.id,'')):''
  const image=d.images.find(im=>im.id===c.image)
  const mounts=(c.mounts||[]).map(m=>note(`${m.pool} / ${m.name}  →  ${m.target} · ${m.readOnly?'只读':'读写'}`)).join('')
  const ports=(c.ports||[]).map(p=>note(`${p.lan?'全部 IPv4':'本机'} · ${p.host} → ${p.guest}/${p.protocol}`)).join('')
  const limits=c.managed&&!missing?note(`${c.cpu} CPU · ${c.memory} MiB · ${c.network==='none'?'无网络':'Docker 网桥'} · ${c.auto?'开机自启':'手动启动'}`):''
  return row(c.name,note((image?caption(image):id(c.image))+' · '+(c.status||id(c.id)))+limits+mounts+ports,buttons,pill((states[c.state]||c.state)+(c.managed?'':' · 外部只读'),on?'green':missing?'red':'gray'))
 }).join('')||empty('没有容器','docker','先拉取可信镜像，再从镜像页创建容器。')
 const images=()=>d.images.map(im=>row(caption(im),note(`${id(im.id)} · ${bytes(im.bytes)} · ${date(im.created?new Date(im.created*1000).toISOString():'')}`),
 short('创建容器','create',im.id,'plus','primary')+short('详情','inspect',im.id,'info')+(im.inUse?'':runButton('remove-image',im.id,'trash','danger')),im.inUse?pill('使用中'):'')).join('')||empty('本机没有镜像','docker','选择仓库，输入镜像路径与标签。下载后不会自动运行。')
 const jobs=()=>d.jobs.map(v=>row(v.ref,note(`${date(v.started)} · 存档 ${bytes(v.bytes)}${v.finished?' · '+date(v.finished):''}`)+(v.message?hint(v.message,'warning'):''),
 v.active&&v.stage!=='import'?runButton('cancel',v.id,'stop'):v.stage==='failed'?action('服务日志','journal','log','compact'):'',pill(stages[v.stage]||v.stage,v.active?'blue':v.stage==='failed'?'red':v.stage==='done'?'green':'gray'))).join('')||empty('本次服务启动后没有下载记录','download')
 const volumes=()=>hint('专属卷位于所选存储池的独立目录，随容器移除而保留。相同 UID 的新容器可复用空闲卷。关联期间禁止卸载该池。')+
 (d.volumes.map(v=>row(v.pool+' / '+v.name,note('UID '+v.uid),v.inUse?'':runButton('purge',v.pool+'/'+v.name,'trash','danger'),pill(v.inUse?'关联 '+v.inUse:'空闲',v.inUse?'green':'gray'))).join('')||empty('暂无专属卷','storage','在创建容器时分配。'))
 const registries=()=>row('镜像下载代理',note(route),action('服务分流','route','network','compact'))+
 row('HTTPS 镜像仓库',d.sources.map((v,i)=>`<div class="net-row"><span class="docker-ref">${esc(v)}</span>${pill(i<d.locked?'内置':'自定义',i<d.locked?'blue':'green')}</div>`).join(''),action('管理自定义源','sources','edit','compact'))+
 hint('支持匿名读取和系统信任的 HTTPS 证书。地址可加端口。代理只作用于此处的镜像下载，容器内部网络单独配置。')
 function draw(){
  if(w.closed)return
  const active=d.jobs.some(v=>v.active),download=d.running&&d.fetch
  const top=`<div class="section-title"><div><h2>Docker</h2><small>${esc(d.running?'引擎 '+d.version+' · 系统盘可分配 '+bytes(space.available):d.installed?'引擎未就绪':'未安装 Docker 引擎')}</small></div><div class="toolbar wrap">
  ${d.running&&d.images.length?action('创建容器','create','plus'):''}${download?action(active?'下载任务':'拉取镜像',active?'tasks':'pull','download','primary'):action('安装组件','install','download','primary')}
  </div></div>`
  const nav=`<div class="tabs">${Object.entries(sections).map(([key,title])=>`<button data-act="section" data-tab="${key}" aria-pressed="${current===key}" class="${current===key?'active':''}">${title}${key==='jobs'&&active?' · 1':''}</button>`).join('')}</div>`
  const status=demo()?hint('演示数据，仅在内存中模拟 Docker 操作。'):d.notice?hint(d.notice,'warning'):''
  const scroll=w.body.scrollTop
  w.html(`<div class="page docker-view">${top}${nav}${status}${d.running?'':action('系统服务','services','services','compact')}<div class="stack">${({containers,images,jobs,volumes,registries})[current]()}</div></div>`)
  w.body.scrollTop=scroll
 }
 const apply=result=>{
  if(w.closed)return
  d=result.docker;space=result.systemSpace||{}
  for(const k of ['containers','images','jobs','volumes','sources'])d[k]??=[]
  draw()
 }
 async function refresh(){
  const n=++seq
  try{
   const currentData=await hostInfo('docker')
   if(w.closed||n!==seq)return
   apply(currentData)
   if(current==='registries'){
    try{route=routeLabel((await api('system')).settings,'docker')}catch{route='暂时无法读取代理'}
    if(n===seq&&current==='registries')draw()
   }
  }catch(e){if(n===seq&&!w.closed)w.html(`<div class="page">${hint(e.message,'warning')}${action('重试','retry','refresh')}</div>`)}
 }
 async function create(key){
  const im=d.images.find(v=>v.id===key)||d.images[0]
  if(!im)return
  const info=(await submit('inspect',{id:im.id})).docker.details
  const pools=choices(d.pools||[])
  const disks=(d.volumes||[]).filter(v=>!v.inUse).map(v=>v.pool+'/'+v.name+' · UID '+v.uid)
  const mount=(target='')=>`<div class="card stack" data-mount><div class="form-grid">${select('存储池','pool',pools)}${field('新建或复用卷名','vol','','text','required maxlength="40" pattern="[a-z][a-z0-9\\-]{0,39}"')}</div>${field('容器内目标','target',target,'text','required placeholder="/data" maxlength="192"')}<div class="space-between">${check('只读（已有卷）','readOnly')}${action('移除','del','minus','compact')}</div></div>`
  const port=()=>`<div class="card stack" data-port><div class="form-grid">${field('主机端口','host','','number','required min=1024 max=65535')}${field('容器端口','guest','','number','required min=1 max=65535')}</div><div class="form-grid">${select('协议','protocol',{tcp:'TCP',udp:'UDP'})}${select('发布范围','lan',{no:'绑定 127.0.0.1',yes:'所有 IPv4 接口'})}</div>${action('移除','del','minus','compact')}</div>`
  const result=await dialog('创建容器',formNav({base:'基本信息',volume:'专属卷',network:'网络',env:'环境与参数'})+
   `<div data-fields="base" class="stack">${note(caption(im)+' · '+info.os+'/'+info.arch)}${field('容器名','name','','text','required maxlength="40" pattern="[a-z][a-z0-9\\-]{0,39}" placeholder="小写字母开头，允许数字和短横线"')}
    <div class="form-grid">${field('CPU 上限（核）','cpu','1','number','min=1 max=32 required')}${field('内存（MiB）','memory','512','number','min=64 max=65536 step=16 required')}</div>
    ${field('非特权 UID / GID','uid','65532','number','min=1000 max=65534 required')}
    ${hint('镜像必须支持非 root 和只读根文件系统。每个容器最多 256 个进程，/tmp 限 32 MiB。创建完成后需手动启动。')}
    ${check('我已核对镜像来源和运行权限','agree',false,'yes','required')}</div>
    <div data-fields="volume" class="stack">${disks.length?note('可复用 · '+disks.join('，')):''}
    ${d.pools?.length?hint('目标为容器内路径。镜像声明的每个卷都需要显式分配。')+`<div class="stack" data-mounts>${(info.mounts||[]).map(mount).join('')}</div>`+action('添加专属卷','mount','plus','compact'):hint('没有可用存储池。使用持久卷前请先创建或挂载存储池。','warning')}</div>
    <div data-fields="network" class="stack">${select('网络模式','network',{none:'无外部网络',bridge:'Docker 网桥'})}
     <div class="stack" data-net hidden>${hint('桥接容器可访问网络和局域网。Docker 转发流量可能绕过主机入站规则。绑定回环也不能保证旧版引擎对同网段隔离，敏感服务请勿发布。','warning')}
      ${info.ports?.length?note('镜像声明 · '+info.ports.join('，')):''}<div class="stack" data-ports></div>${action('映射端口','port','plus','compact')}
      ${check('允许网桥联网及上述端口发布','netConsent')}</div></div>
    <div data-fields="env" class="stack">${lines('环境变量 · 每行 NAME=value','env','LANG=C')}${lines('替换镜像默认参数 · 每行一个参数','args','留空沿用镜像默认值')}${hint('变量和参数会保存在 Docker 引擎中，请勿填写机密。')}</div>`,
   {ok:'创建',wide:true,ready:form=>{
    formTabs(form,'base')
    form.elements.network.onchange=()=>{
     const section=$('[data-net]',form)
     section.hidden=form.elements.network.value!=='bridge'
     for(const el of $$('input,select',section))el.disabled=section.hidden
    }
    form.addEventListener('click',ev=>{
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
  if(result){current='containers';apply(result);notice('容器已创建')}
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
 w.refresh=refresh
 w.act=async(act,b)=>{
  if(busy)return
  if(act==='retry')return refresh()
  if(!d)return
  if(act==='tasks'||act==='section'){
   current=act==='tasks'?'jobs':b.dataset.tab
   draw();if(current==='registries')await refresh()
   return
  }
  if(act==='services')return openApp('services')
  if(act==='journal')return openApp('events',{tab:'journal',unit:'zslm-nas-pull.service'})
  if(act==='install'||act==='route')return openApp('system',{tab:act==='install'?'software':'routes',preset:'docker'})
  busy=true;seq++
  try{
   let key=b.dataset.id,result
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
 w.repeat(async()=>{if(!busy&&!w.layers.length&&d?.jobs.some(v=>v.active))await refresh()},3000)
 w.html(loading())
 await refresh()
}
