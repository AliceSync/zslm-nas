import {editGrant,networkTitle,grantDetails} from './grants.js'
import {$,$$,field,check,parent,hostInfo,admin,state,demo,api,readStatus,openApp,notice,action,esc,bytes,badge,hint,loading,empty,tile,select,pill} from './core.js'

const endpoint='addons/autotask'
const logs=()=>openApp('events',{tab:'journal',unit:'zslm-nas-autotask.service'})
const settings=()=>openApp('system',{tab:'addons'})
const active=s=>s?.running&&s?.version&&!s.storageError

function publish(view){
 if(!view?.status)return
 const item=state.apps.get('autotask')
 if(item)item.hidden=!view.status.installed
 if(!active(view.status))state.windows.get('autotask')?.disconnect?.()
}

export async function discoverAddons(){
 if(!admin()||demo())return
 try{publish(await readStatus(endpoint,12000))}catch{}
}

function progress(op){
 const percent=op.total?Math.min(100,Math.floor(100*op.loaded/op.total)):0
 return `<div class="card stack addon-progress" role="status"><div class="line wrap"><i class="spin"></i><b>${esc(op.phase)}</b></div>
  ${op.total?`<progress value="${percent}" max="100"></progress><small>${bytes(op.loaded)} / ${bytes(op.total)} · ${percent}%</small>`:''}</div>`
}

const tabs={overview:'概览',versions:'版本',dirs:'目录',network:'网络',resources:'资源',logs:'日志'}
const brief=(label,content)=>`<div class="space-between wrap"><span>${esc(label)}</span><strong class="selectable">${esc(content)}</strong></div>`
const jump=(label,name,cls='compact')=>action(label,'addon-detail','',cls,`data-key="${name}"`)

export function addonPane(w,refresh){
 let data,engine,serial=0,issue='',busy=false,current='',query='',filter='all'
 const load=async()=>{
  const n=++serial
  try{
   const [view,docker]=await Promise.all([readStatus(endpoint),state.me.managed&&!state.me.remote&&!data?.operation?hostInfo('docker').catch(()=>null):null])
   if(w.closed||n!==serial)return
   issue=''
   data=view
   if(docker)engine=docker.docker
   publish(view)
  }catch(e){
   if(w.closed||n!==serial)return
   issue=e.message
  }
  refresh()
 }
 const installed=()=>data.status||{}
 const updated=()=>installed().version&&data.releases?.[0]?.version!==installed().version&&data.releases?.some(r=>r.version===installed().version)
 const statusText=()=>data.operation?'操作中':installed().warning?'需要检查':!installed().installed?'未安装':active(installed())?'运行中':'已停止'
 function catalog(){
  const st=installed(),owner=data.grant?.user
  const list=[
   {id:'autotask',name:'AutoTask',source:'AliceSync · 已审核发行包',status:statusText(),version:st.version,installed:st.installed,warning:st.warning,update:updated(),info:'按时间或事件执行请求、订阅和通知。',meta:(st.data?'私有盘 1 GiB':'按需安装')+' · '+(data.grant?.enabled?networkTitle[data.grant.network.mode]+' · '+owner:'无目录和网络授权'),button:jump('管理','overview','primary compact')+(active(st)?action('打开','addon-open','grid','compact'):'')},
   ...state.me.managed&&!state.me.remote?[{id:'docker',name:'Docker',source:'Debian · 系统软件包',info:'下载镜像、管理容器和持久卷。',meta:engine?.running?`${engine.images?.length||0} 个镜像 · ${bytes((engine.images||[]).reduce((sum,x)=>sum+x.bytes,0))} 逻辑总量 · 独立卷`:'系统服务 · 仅管理员',status:!engine?'无法读取':!engine.installed?'未安装':engine.running?'运行中':'已停止',version:engine?.version,installed:engine?.installed,warning:!engine||engine.notice,button:action('管理','addon-docker','docker','compact')}]:[]
  ]
  const filters={all:'全部',installed:'已安装',update:'可更新',warning:'需检查'}
  return `<div class="stack component-list"><div class="line wrap">${field('搜索组件','findAddon',query,'search','placeholder="名称或来源"')}${select('筛选','filterAddon',filters,filter)}</div>
   <div class="shop-grid">${list.map(v=>`<section class="card stack shop-item addon-info" data-component="${v.id}" data-text="${esc((v.name+' '+v.source).toLowerCase())}" data-groups="${['all',...Object.keys(filters).filter(k=>v[k])].join(' ')}">
    <div class="line">${tile(v.id,44)}<div class="stack-info grow"><strong>${v.name}</strong><small>${esc(v.source)}</small></div></div>
    <div class="line wrap">${pill(v.status,v.warning?'red':v.status==='运行中'?'green':'gray')}${v.version?badge(v.version):''}${v.update?badge('可更新'):''}</div>
    <p>${esc(v.info)}</p><small>${esc(v.meta)}</small><div class="toolbar wrap">${v.button}</div>
   </section>`).join('')}</div>
   <div data-no-addon hidden>${empty('没有符合条件的组件','plugins')}</div>
   ${hint('附加组件由系统维护。第三方 GNAPP 包在应用商店单独安装和授权。')}</div>`
 }
 function bind(){
  const search=$('[name=findAddon]',w.body),choice=$('[name=filterAddon]',w.body)
  if(!search||!choice)return
  const apply=()=>{
   query=search.value;filter=choice.value
   let visible=0
   for(const c of $$('[data-component]',w.body)){
    c.hidden=!c.dataset.text.includes(query.trim().toLowerCase())||!c.dataset.groups.split(' ').includes(filter)
    if(!c.hidden)visible++
   }
   $('[data-no-addon]',w.body).hidden=visible>0
  }
  search.oninput=choice.onchange=apply
  apply()
 }
 function versions(){
  const st=installed()
  const choices={'':'请选择版本'}
  for(const r of data.releases||[])choices[r.version]='v'+r.version+' · '+(r.channel==='rc'?'RC 候选版':'稳定版')+' · '+bytes(r.bytes)
  const text=st.installed?'修复安装':'安装'
  const locked=demo()||state.me.remote||st.storageError?'disabled':''
  return `<div class="card stack addon-installer">
   <div class="space-between wrap"><h3>${text} AutoTask</h3>${badge('手动选择版本','blue')}</div>
   <div class="addon-options">${select('发行版本','addon-version',choices)}
    <div class="line wrap">${action('下载并'+text,'addon-install','download','primary',locked)}${action('离线安装','addon-local','upload','',locked)}</div></div>
   <small>只接受已核对的 GitHub 官方包。首次安装分配 1 GiB 私有盘，并保留 4 GiB 系统维护空间。升级前先创建还原点，切换版本需先卸载程序。</small>
   ${demo()?hint('本机演示仅展示可选版本，不下载或启动服务。'):''}</div>`+
   (st.installed||st.checkpoint?`<div class="card stack"><h3>版本与数据还原点</h3>${brief('已保存版本',st.checkpoint||'暂无')}
    ${hint('停服并关闭自启后可创建或恢复。恢复会一起切换程序和私有数据，当前状态变为还原点，目录和网络需重新授权。')}
    ${st.installed&&st.inactive&&!st.enabled&&!state.me.remote?`<div class="line wrap">${action('创建还原点','addon-snapshot','plus')}${st.checkpoint?action('恢复还原点','addon-rollback','refresh'):''}</div>`:''}</div>`:'')
 }
 function access(){
  const st=installed(),g=data.grant,net=current==='network'
  if(!data.adapter||!st.installed||state.me.remote)return hint('安装后请从本地管理入口配置权限。')
  const owner=g?.user===state.me.user
  const ready=owner&&g?.enabled
  const info=net?'组件只可访问经过检查的公网 HTTP 和 HTTPS 服务。任务使用 NAS 代理出口和 DNS，关闭网络后无法外连。':'手动在组件和个人目录之间传递 JSON 任务定义。禁止覆盖，导入后任务保持停用。组件不直接挂载存储池。'
  return `<div class="card stack shop-item">${hint(info)}
   ${g?brief('授权人',g.user):''}${ready?grantDetails(g,data.effective):hint(g?.enabled?'由其他管理员授权。重新分配将替换原有目录和网络策略。':'当前无授权，网络和目录均关闭。')}
   <div class="line wrap">${action(ready?'编辑权限':'设置权限','addon-grant','edit','primary')}${g?.enabled?action('收回全部权限','addon-revoke','stop','compact'):''}</div></div>
   ${!net&&ready&&active(st)?`<div class="card stack"><h3>任务定义</h3><div class="toolbar wrap">
    ${g.directories?.some(v=>v.access&2)?action('从目录导入','addon-import','folder'):''}
    ${g.directories?.some(v=>v.access&4)?action('导出到目录','addon-export','upload'):''}
    ${g.directories?.some(v=>v.access&6)?'':hint('请添加有读取或新建权限的目录。')}</div></div>`:''}`
 }
 function detail(){
  const st=installed(),ready=active(st),local=!state.me.remote
  if(current==='versions')return data.releases?.length?versions():hint('此平台没有已审核的版本。')
  if(current==='dirs'||current==='network')return access()
  if(current==='logs')return `<div class="card stack">${st.warning?hint(st.warning,'warning'):''}${hint('在日志中心查看服务启动错误与管理员的操作记录。具体任务历史见 AutoTask 面板。')}
    <div class="toolbar wrap">${action('服务日志','addon-logs','log','compact')}${action('操作记录','addon-audit','events','compact')}</div></div>`
  if(current==='resources')return `<div class="card stack">
    ${brief('私有状态盘',st.data?'1 GiB':'未分配')}${brief('文件系统使用量',data.usage?bytes(data.usage.used)+' / '+bytes(data.usage.total):'运行时读取')}
    ${brief('系统盘占用',bytes(st.allocated))}${brief('内存上限','384 MiB · 禁止交换')}${brief('CPU 上限','1.2 核')}${brief('任务线程上限','96')}${hint('组件使用独立身份、只读程序和独立网络空间。上限由系统服务强制执行。')}</div>`
  const controls=(!st.installed&&local?jump('选择版本','versions','primary'):'')+
    (ready?action('打开面板','addon-open','grid','primary'):'')+
    (local&&st.installed&&!st.running&&st.version&&!st.storageError?action('启动','addon-start','play','primary'):'')+
    (local&&st.running?action('停止','addon-stop','stop'):'')+
    (local&&st.installed?action(st.enabled?'关闭自启':'开机启动',st.enabled?'addon-disable':'addon-enable','','compact'):'')+
    (local&&st.installed?action('卸载','addon-uninstall','trash','compact'):'')+
    (local&&!st.installed&&st.data?action('清除保留数据','addon-purge','trash','danger compact'):'')
  return `<div class="card stack addon-info"><div class="space-between wrap"><strong>AutoTask ${esc(st.version)}</strong>${pill(statusText(),ready?'green':'gray')}</div>
   <p>所有管理员共用任务和运行历史。禁止执行系统程序、访问宿主网络或局域网。</p>
   ${st.warning?hint(st.warning,'warning'):''}${brief('发行者','AliceSync · Linux amd64 标准版')}
   ${brief('自启',st.enabled?'已开启':'已关闭')}${brief('出站网络',data.grant?.enabled?networkTitle[data.grant.network.mode]:'禁止联网')}
   ${brief('数据盘',st.data?'独立 1 GiB':'未分配')}<div class="toolbar wrap">${controls}</div></div>`
 }
 function html(){
  if(issue)return `<div class="card stack">${hint(issue,'warning')}${action('重试','retry','refresh','compact')}</div>`
  if(!data)return loading()
  if(data.operation||busy)return progress(data.operation||{phase:'正在提交组件操作…'})
  if(!current)return catalog()
  return `<div class="stack"><div class="line wrap">${jump('全部组件','')}<b>AutoTask</b></div>
   <div class="tabs">${Object.entries(tabs).map(([key,label])=>`<button type="button" data-act="addon-detail" data-key="${key}" aria-pressed="${current===key}" class="${current===key?'active':''}">${label}</button>`).join('')}</div>${detail()}</div>`
 }
 async function authorize(revoke){
  const g=data.grant,other=g?.user&&g.user!==state.me.user,p=data.adapter
  if(!p)return
  if((other||revoke)&&!await w.dialog(revoke?'收回全部权限':'更换授权人',hint('原目录、代理和网络权限将全部撤销。已导出或传输的数据无法收回。','warning'),{ok:'确认',danger:true}))return
  const save=grant=>api(endpoint,{action:'grant',token:data.status.token,revision:data.revision,accept:true,grant})
  const done=revoke?await save({id:g.id,user:state.me.user,enabled:false,digest:p.digest,app:p.manifest.id}):await editGrant(w,{pkg:p,homes:data.homes,user:state.me.user,
   previous:other?{id:g.id,enabled:false}:g,save,initial:current,adapter:{
    about:'此为整机服务，所有管理员共享任务。只有当前授权人能通过此处导入导出。更改授权会断开正在使用的网络连接。',
    directory:'选择一个或多个目录。读取允许导入，新建允许导出，均通过 NAS 手动传递。其他用户的目录不能直接挂载。',
    network:'仅允许公网目标。HTTP 核对请求主机，HTTPS 核对 TLS 服务名和解析地址。公网模式只放通标准端口。网络关闭时任务无法外连。'}})
  if(done){await load();notice('组件权限已更新')}
 }
 async function transfer(op){
  const importing=op==='import'
  const roots=data.grant.directories.filter(v=>v.access&(importing?2:4))
  const title=importing?'导入任务定义':'导出任务定义'
  const send=(action,extra={})=>api(endpoint,{action,revision:data.revision,token:data.status.token,...extra})
  const picks=importing?[]:(await send('tasks')).tasks||[]
  if(!importing&&!picks.length)return w.view(title,hint('当前没有可导出的任务。'))
  const root=await w.dialog(title,select('授权目录','folder',Object.fromEntries(roots.map(v=>[v.path,v.path])))+
    (importing?'':select('任务','task',Object.fromEntries(picks.map(v=>[v.id,v.name+' · '+v.id.slice(0,6)])))),{ok:'下一步'})
  if(!root)return
  let folder=root.folder,cursor='',file=''
  for(;;){
   const page=await send('browse',{folder,cursor})
   const items=(page.items||[]).filter(v=>v.dir||importing&&(v.rights&2)&&v.size<=2*1024*1024&&v.name.toLowerCase().endsWith('.json'))
   const choices={...!importing&&{here:'导出到此目录'},...folder!==root.folder&&{up:'上一级'},...Object.fromEntries(items.map((v,i)=>['f'+i,(v.dir?'目录 · ':'文件 · ')+v.name])),...page.next&&{more:'下一页…'}}
   if(!Object.keys(choices).length)return w.view(title,hint('此目录没有可读取的 JSON 任务定义，最大 2 MiB。'))
   const step=await w.dialog(title,`<small class="selectable">${esc(folder)}</small>`+select('选择位置','entry',choices),{ok:'下一步'})
   if(!step)return
   if(step.entry==='more'){cursor=page.next;continue}
   cursor=''
   if(step.entry==='up'){folder=parent(folder);continue}
   if(step.entry==='here')break
   const f=items[+step.entry.slice(1)]
   if(f.dir){folder=f.path;continue}
   file=f.name;break
  }
  const result=await w.dialog(title,`<small class="selectable">${esc(folder)}</small>`+
   (importing?brief('文件',file):field('新文件名','file','autotask-'+root.task.slice(0,8)+'.json','text','required maxlength="200"'))+
   hint(importing?'只导入已审阅的任务。导入后保持停用，请在组件面板核对再运行。':'任务定义可能包含自定义参数和地址。请确保目标目录权限合适。已有同名文件将拒绝写入。','warning'),
   {ok:importing?'导入并停用':'新建文件',submit:x=>send(op,{folder,file:file||x.file,task:root.task,accept:true})})
  if(result)notice(importing?'任务已导入，未启用':'已导出任务定义')
 }
 async function act(op,b){
  if(op==='addon-open')return openApp('autotask')
  if(op==='addon-logs')return logs()
  if(op==='addon-audit')return openApp('events')
  if(op==='addon-docker')return openApp('docker')
  if(op==='addon-detail'){current=b.dataset.key;refresh();return}
  if(busy||!data||data.operation||state.me.remote)return
  if(op==='addon-grant'||op==='addon-revoke')return authorize(op==='addon-revoke')
  if(op==='addon-import'||op==='addon-export')return transfer(op.slice(6))
  const st=installed()
  let send
  if(op==='addon-install'||op==='addon-local'){
   const picker=$('[name=addon-version]',w.body)
   const release=data.releases.find(v=>v.version===picker?.value)
   if(!release){picker?.focus();throw Error('请先选择发行版本')}
   const {version,sha256}=release,local=op==='addon-local'
   const file='AutoTask-'+version+'-linux-amd64.tar.gz'
   const ok=await w.dialog('安装 AutoTask · v'+version,
     (local?`<label class="field"><span>${esc(file)}</span><input type="file" name="archive" accept=".gz,application/gzip" required></label>`:`<p>从 GitHub 下载 ${esc(file)}（${bytes(release.bytes)}）。</p>`)+
     `<small class="selectable addon-check">SHA-256 · ${esc(sha256)}</small>`+
     hint(st.installed?'将重启组件，正在运行的任务会中断。自启配置保留。':'安装后启动并启用开机自启，默认无目录或网络权限。','warning')+
     (release.channel==='rc'?check('确认使用此 RC 候选版','candidate',false,'yes','required'):''),{
      ok:local?'核对并安装':'下载并安装',submit:x=>{
       if(!local)return true
       if(x.archive?.size!==release.bytes)throw Error('文件大小与所选版本不符')
       return x.archive
      }
     })
   if(!ok)return
   send=()=>local?api(endpoint,ok,{raw:true,method:'PUT',headers:{'Content-Type':'application/octet-stream','X-Addon-Version':version,'X-Addon-Revision':st.token}}):
     api(endpoint,{action:'install',token:st.token,version})
  }else{
   const verb=op.slice(6)
   if(!['stop','start','enable','disable','uninstall','purge','snapshot','rollback'].includes(verb))return
   const warning={stop:['停止 AutoTask','中断正在运行的任务，自启设置保持不变。'],uninstall:['卸载 AutoTask','移除程序并取消自启。保留任务、密钥、下载与还原点，收回目录和网络授权。'],
    purge:['清除保留数据','包括所有任务、私有密钥、下载文件和还原点。删除后无法恢复。'],
    snapshot:['创建还原点','同时保存程序和私有数据盘。已有还原点将被替换。'],
    rollback:['恢复还原点','切换到已保存的程序和私有盘。恢复后请重新授权并手动启动。']}[verb]
   if(warning&&!await w.dialog(warning[0],hint(warning[1],'warning')+
    (verb==='purge'?check('已确认永久清除','remove',false,'yes','required'):''),{ok:warning[0],danger:verb!=='snapshot'}))return
   send=()=>api(endpoint,{action:verb,token:st.token,accept:!!warning})
  }
  busy=true;serial++;refresh()
  try{
   publish(await send())
   current='overview'
   notice('AutoTask 操作已完成')
  }finally{busy=false;await load()}
 }
 return {html,load,act,bind,tick:()=>busy||data?.operation?load():undefined}
}
export async function autoTaskWindow(w){
 let revision=0,dispose
 function closeFrame(){
  revision++
  dispose?.()
  dispose=null
 }
 function offline(text){
  closeFrame()
  w.html(`<div class="addon-offline">${empty('AutoTask 暂不可用','plugins',text)}<div class="line wrap">
   ${action('重新连接','retry','refresh','primary')}${action('附加组件','manage','system')}${action('服务日志','logs','log')}</div></div>`)
 }
 function mount(){
  const id=Array.from(crypto.getRandomValues(new Uint8Array(16)),n=>n.toString(16).padStart(2,'0')).join('')
  w.html(`<div class="addon-frame">${loading()}</div>`)
  const root=$('.addon-frame',w.body)
  const frame=document.createElement('iframe')
  frame.title='AutoTask 任务面板'
  frame.sandbox='allow-scripts allow-downloads'
  frame.referrerPolicy='no-referrer'
  frame.hidden=true
  let channel,closed=false,ready=false
  const theme=()=>channel?.postMessage({type:'scheme',value:document.documentElement.dataset.scheme})
  const observer=new MutationObserver(theme)
  const calls=new Map()
  const timer=setTimeout(()=>offline('面板没有按时就绪，请检查服务状态或更新浏览器。'),30000)
  function focus(){
   requestAnimationFrame(()=>{
    if(!closed&&document.activeElement===frame&&state.top!==w&&!w.el.hidden)openApp(w.id)
   })
  }
  // One private MessagePort, transferred by this particular opaque frame.
  // A nested, unrelated or re-navigated frame cannot request a second port.
  function receive(event){
   if(closed||channel||event.source!==frame.contentWindow||event.origin!=='null'||event.data?.type!=='zslm-autotask'||event.data.id!==id||event.ports.length!==1)return
   removeEventListener('message',receive)
   channel=event.ports[0]
   observer.observe(document.documentElement,{attributes:true,attributeFilter:['data-scheme']})
   theme()
   channel.onmessage=async({data})=>{
    if(closed||!data||w.closed)return
    if(data.type==='close')return w.close()
    if(data.type==='fail'||data.type==='detach')return offline('会话已经结束，请检查组件状态。')
    if(data.type==='ready'){
     if(!ready){
      ready=true
      clearTimeout(timer)
      $('.empty',root)?.remove()
      frame.hidden=false
     }
     return
    }
    const {id,method,path,body,etag}=data
    if(!Number.isSafeInteger(id)||id<1)return
    if(data.type==='abort'){calls.get(id)?.abort();return}
    if(data.type!=='request'||calls.has(id)||calls.size>=6)return
    if(![method,path,body,etag].every(x=>typeof x==='string')||path.length>4096||!path.startsWith('/api/')||body.length>8*1024**2||etag.length>66||!['GET','POST','PUT','DELETE'].includes(method))return
    const ctl=new AbortController()
    calls.set(id,ctl)
    const limit=setTimeout(()=>ctl.abort(),path.endsWith('/verify')?130000:26000)
    try{
     const result=await api(endpoint+'/request',{method,path,body,etag},{background:method==='GET',signal:ctl.signal})
     if(!closed)channel.postMessage({id,body:result.body,status:result.status,etag:result.etag})
    }catch(e){
     if(closed||ctl.signal.aborted)return
     if(e.status===401||e.status===403||e.status===503)return offline(e.message)
     channel.postMessage({id,status:e.status||503,body:{error:e.message}})
    }finally{
     clearTimeout(limit)
     calls.delete(id)
    }
   }
  }
  dispose=()=>{
   closed=true
   clearTimeout(timer)
   removeEventListener('message',receive)
   removeEventListener('blur',focus)
   for(const ctl of calls.values())ctl.abort()
   observer.disconnect()
   channel?.close()
   frame.remove()
  }
  addEventListener('message',receive)
  addEventListener('blur',focus)
  frame.src='/api/'+endpoint+'/frame?id='+id
  root.append(frame)
 }
 async function load(){
  closeFrame()
  const n=revision
  w.html(loading())
  const view=await readStatus(endpoint)
  if(w.closed||revision!==n)return
  if(!active(view.status))return offline(view.status?.warning||'请在系统设置的附加组件中安装并启动 AutoTask。')
  mount()
 }
 w.act=act=>act==='manage'?settings():act==='logs'?logs():undefined
 w.disconnect=()=>offline('组件已停止。任务与数据仍保留在专用数据盘内。')
 w.clean.push(closeFrame)
 w.refresh=load
 await load()
}
