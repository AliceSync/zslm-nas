import {$,admin,state,demo,api,readStatus,openApp,notice,action,esc,bytes,badge,hint,loading,empty,tile,select,pill} from './core.js'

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

export function addonPane(w,refresh){
 let data,serial=0,issue='',busy=false
 const load=async()=>{
  const n=++serial
  try{
   const view=await readStatus(endpoint)
   if(w.closed||n!==serial)return
   issue=''
   data=view
   publish(view)
  }catch(e){
   if(w.closed||n!==serial)return
   issue=e.message
  }
  refresh()
 }
 function html(){
  const log=demo()?'':action('服务日志','addon-logs','log','compact')
  if(issue)return `<div class="card stack">${hint(issue,'warning')}<div class="line">${action('重试','retry','refresh','compact')}${log}</div></div>`
  if(!data)return loading()
  const st=data.status||{},running=active(st)
  const status=data.operation?'操作中':st.warning?'需要检查':!st.installed?'未安装':running?'运行中':'已停止'
  const header=`<div class="card stack addon-info"><div class="space-between wrap"><div class="line">
   ${tile('autotask',51)}<div class="stack-info"><strong>AutoTask ${st.version?'· v'+esc(st.version):''}</strong><small>AliceSync · Linux amd64 · 标准版</small></div></div>
   ${pill(status,st.warning?'orange':running?'green':'gray')}</div>
   <p>按时间或事件触发网络请求、订阅和通知。所有管理员共用一个实例。</p>
   ${st.warning?hint(st.warning,'warning'):''}`
  if(data.operation||busy)return header+'</div>'+progress(data.operation||{phase:'正在提交操作…'})
  const controls=[running?action('打开面板','addon-open','grid','primary'):'',
    st.installed&&!st.running&&st.version&&!st.storageError?action('启动并自启','addon-start','play','primary'):'',
    st.running||st.enabled?action('停止并关闭自启','addon-stop','stop'):'',
    log,st.installed?action('卸载','addon-uninstall','trash','compact'):''].join('')
  const info=`<div class="addon-scope"><span>独立数据盘 · 1 GiB${st.data?' · 已保留':''}</span><span>不访问 NAS 文件</span><span>禁止本机脚本与内网访问</span></div>`
  const intro=header+info+(controls?`<div class="line wrap">${controls}</div>`:'')+'</div>'
  if(st.storageError)return intro
  const install=st.installed?'重新安装':'安装'
  const choices={'':'请选择版本'}
  for(const r of data.releases||[])choices[r.version]='v'+r.version+' · '+(r.channel==='rc'?'RC 候选版':'稳定版')+' · '+bytes(r.bytes)
  if(!data.releases?.length)return intro+hint('当前平台还没有已核对的版本。')
  const box=`<div class="card stack addon-installer">
    <div class="space-between wrap"><h3>${install} AutoTask</h3>${badge('手动选择版本','blue')}</div>
    <div class="addon-options">${select('发行版本','addon-version',choices)}
     <div class="line wrap">${action('下载并'+install,'addon-install','download','primary',demo()?'disabled':'')}${action('离线安装','addon-local','upload','',demo()?'disabled':'')}</div>
    </div>
    <small>只接受已核对的 GitHub 官方发行包。RC 为候选版本，可能存在尚未发现的问题。${st.data?'将使用已保留的任务与密钥。':'首次安装需系统盘至少有 2 GiB 可用空间。'}</small>
    ${demo()?hint('本机演示仅展示可选版本，不下载或启动服务。'):''}
   </div>`
  return intro+(st.installed&&st.version?`<details class="addon-more"><summary>修复安装</summary>${box}</details>`:box)
 }
 async function act(op){
  if(op==='addon-open')return openApp('autotask')
  if(op==='addon-logs')return logs()
  if(busy||!data?.status||data.operation)return
  const st=data.status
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
     hint((st.installed?'将重启组件，正在运行的任务可能中断。':'安装后立即启动并启用开机自启。')+'卸载时保留任务、下载与密钥。'+(release.channel==='rc'?'此版本为 RC 候选版。':''),'warning'),{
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
   if(!['stop','start','uninstall'].includes(verb))return
   if(verb!=='start'){
    const remove=verb==='uninstall'
    const yes=await w.dialog(remove?'卸载 AutoTask':'停止 AutoTask',
     hint('正在运行的任务将中断，并取消开机自启。'+(remove?'仅移除程序，专用数据盘中的任务、密钥和下载文件将保留。':'再次启动时将恢复自启。'),'warning'),
     {ok:remove?'卸载并保留数据':'停止',danger:true})
    if(!yes)return
   }
   send=()=>api(endpoint,{action:verb,token:st.token})
  }
  busy=true;serial++;refresh()
  try{
   const result=await send()
   publish(result)
   data=result
   notice(result.status?.running?'AutoTask 已启动':result.status?.installed?'AutoTask 已停止':'已卸载 AutoTask，数据已保留')
  }catch(e){
   await load()
   throw e
  }finally{busy=false;serial++;refresh()}
 }
 return {html,load,act,tick:()=>busy||data?.operation?load():undefined}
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
