import {icon,tile} from './icons.js'
export {icon,tile}

// Plan expiry and idle time are measured by the NAS. A workstation may
// have the wrong time even while the authenticated HTTPS session is valid.
let serverOffset
export const serverNow=()=>serverOffset===undefined?Date.now():performance.now()+serverOffset

export const $=(selector,root=document)=>root.querySelector(selector)
export const $$=(selector,root=document)=>[...root.querySelectorAll(selector)]
export const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
export const fmt=(n,d=1)=>Number(n||0).toLocaleString('zh-CN',{maximumFractionDigits:d})
export const bytes=n=>{
  n=Number(n)||0
  if(!Number.isFinite(n)||n<=0)return '0 B'
  const i=Math.min(5,Math.max(0,Math.floor(Math.log(n)/Math.log(1024))))
  return fmt(n/1024**i,i>2?2:1)+' '+['B','KiB','MiB','GiB','TiB','PiB'][i]
}
export const date=(d,time=true)=>{
  if(!d||d.startsWith('0001'))return '—'
  const y=new Date(d),pad=n=>String(n).padStart(2,'0')
  return `${y.getFullYear()}-${pad(y.getMonth()+1)}-${pad(y.getDate())}${time?' '+pad(y.getHours())+':'+pad(y.getMinutes()):''}`
}
export function ago(d){
  if(!d)return '—'
  const sec=Math.max(0,(serverNow()-new Date(d).getTime())/1000)
  return sec<60?'刚刚':sec<3600?Math.floor(sec/60)+' 分钟前':sec<86400?Math.floor(sec/3600)+' 小时前':date(d,false)
}
export function pathURL(path){return encodeURIComponent(path)}
export function parent(path){return path.slice(0,path.lastIndexOf('/'))||'/'}
export function join(path,name){
  if(!name||name.includes('/')||name==='.'||name==='..')throw Error('请输入单个名称，名称不能包含 /')
  return (path==='/'?'':path)+'/'+name
}

export const state={me:{},overview:null,apps:new Map(),windows:new Map(),layer:10}
export const admin=()=>state.me.role==='admin'
export const demo=()=>!!state.me.demo
export const roleName=role=>({admin:'管理员',member:'用户'}[role]||role)
export const needsPass=()=>!(demo()&&state.me.user==='alice')
export const poolName=id=>{
 const names=state.overview?.poolNames
 return names&&Object.hasOwn(names,id)?names[id]:id
}
export const poolTitle=id=>poolName(id)===id?id:poolName(id)+' · '+id
// A missing or unavailable default must never select the first unrelated pool.
export function appLocations(settings,names,scope=''){
 const pools=Object.fromEntries(names.map(n=>[n,poolTitle(n)]))
 const selected=settings?.overrides?.[scope]||settings,wanted=selected?.pool
 if(!selected?.available||!wanted||!Object.hasOwn(pools,wanted))return {'':wanted?'默认位置不可用，请手动选择':'请选择存储池',...pools}
 return {[wanted]:pools[wanted]+(selected===settings?'（全局）':'（专属）'),...Object.fromEntries(Object.entries(pools).filter(([k])=>k!==wanted))}
}
export const humanPath=p=>p==='/'?'我的文件':p.lastIndexOf('/')===0?poolName(p.slice(1)):p.split('/').pop()
export const paths=()=>state.overview?.volumes||[]
export const defaultDir=()=>paths().find(v=>v.name==='ocean')?.path||paths()[0]?.path||'/'
export function aboutHeader(){
 const b=state.me.build
 return `<div class="about"><img src="/logo.svg" alt=""><h2>${esc(state.me.systemName)}</h2>
  <p>作死Nas · v${esc(state.me.version)} · MIT License</p>
  <p class="selectable">构建 ${esc(b?.id||'local')}</p>
  <p>非盈利组织作死联萌 · <a href="https://zslm.org/" target="_blank" rel="noopener noreferrer">zslm.org ↗</a></p>
  <p><a href="https://github.com/AliceSync/zslm-nas" target="_blank" rel="noopener noreferrer">github.com/AliceSync/zslm-nas ↗</a></p></div>`
}
export const roleLabels={admin:'管理员',member:'用户'}

let background=new AbortController()
export async function signOut(){
  background.abort()
  try{await api('logout',{});expire()}
  catch(e){background=new AbortController();throw e}
}

export async function api(path,body,opts={}){
  if(state.restarting&&path!=='power')throw new DOMException('正在等待重启','AbortError')
  const data=body!==undefined
  const method=opts.method||(data?'POST':'GET')
  const headers={'X-ZSLM-NAS':'1','X-CSRF-Token':state.me.csrf||'',...opts.headers}
  if(opts.background)headers['X-Background']='1'
  if(data&&!opts.raw)headers['Content-Type']='application/json'
  const res=await fetch('/api/'+path,{method,headers,credentials:'same-origin',body:data?(opts.raw?body:JSON.stringify(body)):undefined,signal:opts.signal||(opts.background?background.signal:undefined),keepalive:!!opts.keepalive})
  if(!res.ok){
    let msg
    try{msg=(await res.json()).error}catch{}
    if(res.status===401&&msg?.includes('登录已失效'))expire()
    const error=Error(msg||'请求失败 · HTTP '+res.status)
    error.status=res.status
    throw error
  }
  const stamp=Date.parse(res.headers.get('Date')||'')
  if(Number.isFinite(stamp))serverOffset=stamp-performance.now()
  if(opts.response)return res
  return res.json()
}
// These reads must finish or time out before the next poll. Limit the full
// response, including JSON decoding, without cancelling a maintenance job.
export async function readStatus(path,timeout=30000){
 const parent=background.signal,ctl=new AbortController()
 const stop=()=>ctl.abort()
 if(parent.aborted)stop()
 else parent.addEventListener('abort',stop,{once:true})
 const timer=setTimeout(stop,timeout)
 try{
  return await api(path,undefined,{background:true,signal:ctl.signal})
 }catch(e){
  if(ctl.signal.aborted&&!parent.aborted)throw Error('读取状态超时，请检查管理网络或主机服务。')
  throw e
 }finally{
  clearTimeout(timer)
  parent.removeEventListener('abort',stop)
 }
}
let expired=false
export function expire(){
  if(expired||state.restarting)return
  expired=true
  background.abort()
  sessionStorage.setItem('loggedOut','1')
  window.dispatchEvent(new Event('sessionending'))
  location.reload()
}
export const hostInfo=(op,name='')=>api('host?op='+op+'&name='+encodeURIComponent(name))
export const hostAction=(request,password)=>api('host',{request,password})
export function notice(text,error=false){
  const el=document.createElement('div')
  el.className='toast'+(error?' bad':'')
  el.innerHTML=icon(error?'warn':'circle',18)+'<span>'+esc(text)+'</span>'
  $('#notices').append(el)
  setTimeout(()=>el.remove(),error?6200:3300)
}
export async function attempt(fn){try{return await fn()}catch(e){if(e.name!=='AbortError')notice(e.message||'操作失败',true)}}
export function action(text,name,glyph='',kind='',extras=''){
  return `<button type="button" data-act="${name}" class="btn ${kind}" ${extras}>${glyph?icon(glyph,16):''}${esc(text)}</button>`
}
export function tool(glyph,title,name,extras=''){
  return `<button class="tool" type="button" title="${esc(title)}" aria-label="${esc(title)}" data-act="${name}" ${extras}>${icon(glyph)}</button>`
}
export const empty=(text,ico='folder',detail='')=>`<div class="empty">${icon(ico,35)}<strong>${esc(text)}</strong>${detail?'<span>'+esc(detail)+'</span>':''}</div>`
export const loading=()=>'<div class="empty"><span class="spin"></span>正在读取…</div>'
export const badge=(label,color='blue')=>`<span class="badge ${color}">${esc(label)}</span>`
export const pill=(label,color='green')=>`<span class="badge ${color}"><i></i>${esc(label)}</span>`
export const hint=(text,type='info')=>`<div class="hint ${type}">${icon(type==='warning'?'warn':'info',17)}<span>${esc(text)}</span></div>`
export function field(label,name,value='',type='text',extra=''){
  const auto=type==='password'?'autocomplete="new-password"':'autocomplete="off"'
  return `<label class="field"><span>${esc(label)}</span><input name="${name}" type="${type}" value="${esc(value)}" ${auto} ${extra}></label>`
}
export function select(label,name,choices,selected='',extra=''){
  const entries=Object.entries(choices)
  const field=`<label class="field"><span>${esc(label)}</span><select name="${name}" ${extra}>${entries.map(([k,v])=>`<option value="${esc(k)}" ${selected===k?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`
  if(entries.length<=16)return field
  return `<div class="filter-select"><div class="line"><input type="search" data-filter-select autocomplete="off" maxlength="255" placeholder="筛选${esc(label)}" aria-label="筛选${esc(label)}"><small aria-live="polite">${entries.length} 项</small></div>${field}</div>`
}
// Filtering a list must never select a different user, path or storage pool.
function filterChoices(e){
 const input=e.target
 if(!input.matches?.('[data-filter-select]'))return
 e.stopPropagation()
 if(e.isComposing)return
 if(e.type==='keydown'){if(e.key==='Enter')e.preventDefault();return}
 const field=input.closest('.filter-select'),select=$('select',field)
 const word=input.value.trim().toLowerCase()
 let count=0
 for(const option of select.options){
  const match=!word||(option.label+' '+option.value).toLowerCase().includes(word)
  option.hidden=!match
  if(match)count++
 }
 $('small',field).textContent=word?`匹配 ${count} 项 · 请从下方选择`:`${count} 项`
}
for(const type of ['keydown','input','change','compositionend'])document.addEventListener(type,filterChoices,true)
export const check=(text,name,on=false,value='yes',extra='')=>`<label class="check"><input type="checkbox" name="${name}" value="${esc(value)}" ${on?'checked':''} ${extra}>${esc(text)}</label>`
export const passField=()=>needsPass()?`<input hidden type="text" autocomplete="username" value="${esc(state.me.user)}"><label class="field"><span>确认当前账户密码</span><input type="password" name="password" autocomplete="current-password" required maxlength="256"></label>`:''
export const strongField=(label='设置密码')=>field(label,'newPassword','','password','required minlength="8" maxlength="256" placeholder="至少 8 个字符"')

// Dialog body is built only by app templates. Values from the API must be
// escaped before interpolation. Never evaluate server-provided HTML.
// Prompts live inside their owner's stacking context, even if a slow
// preflight completes while another window has focus.
export function prompts(owner){
 const dialog=(title,body,opts={})=>showPrompt(title,body,{owner,...opts})
 return {dialog,view:(title,body,opts={})=>dialog(title,body,{ok:'关闭',cancel:false,...opts})}
}
export function dialog(title,body,opts={}){return showPrompt(title,body,opts)}
function showPrompt(title,body,opts={}){
  const w=typeof opts.owner==='string'?state.windows.get(opts.owner):opts.owner===undefined?state.top:opts.owner
  if(w?.closed||opts.owner&&!w)return Promise.resolve(null)
  const prior=document.activeElement
  const parent=w?.el||document.body
  const layer=document.createElement('div')
  layer.className=w?'prompt-layer':'floating-prompt'
  const under=w&&(w.layers.at(-1)||w.body)
  if(under)under.inert=true
  if(w){
    w.el.style.setProperty('--title-height', $('.titlebar',w.el).offsetHeight+'px')
    w.layers.push(layer)
    $('[data-act=reload]',w.el).disabled=true
  }
  const dlg=document.createElement('dialog')
  dlg.className='modal '+(opts.wide?'wide ':'')+(opts.className||'')
  const confirm=opts.ok===undefined?'确定':opts.ok
  dlg.innerHTML=`<form>
    <header><h2>${esc(title)}</h2>${tool('close','关闭','close')}</header>
    <section>${body}${opts.pass?passField():''}</section>
    <footer><div class="form-error" role="alert"></div>${opts.cancel===false?'':action(opts.cancel||'取消','close','','flat')}
    ${confirm?`<button type="submit" class="btn ${opts.danger?'danger':'primary'}">${esc(confirm)}</button>`:''}</footer>
  </form>`
  layer.append(dlg)
  parent.append(layer)
  dlg.setAttribute('aria-label',title)
  const form=$('form',dlg)
  return new Promise(resolve=>{
    let answer=null,busy=false,settled=false
    // A native close event can arrive one frame after the dialog has stopped
    // blocking input. Resolve successful submissions in this task so callers
    // can mark stale views inert before another click reaches the old ETag.
    const settle=()=>{
      if(settled)return
      settled=true
      dlg.removeEventListener('close',settle)
      layer.remove()
      if(w){
        w.layers=w.layers.filter(x=>x!==layer)
        ;(w.layers.at(-1)||w.body).inert=false
        $('[data-act=reload]',w.el).disabled=w.layers.length>0
        if(!w.layers.length&&!w.closed)w.onPromptClosed?.()
        if(w===state.top&&!w.closed&&!w.el.hidden&&prior?.isConnected&&w.el.contains(prior))prior.focus({preventScroll:true})
      }
      resolve(answer)
    }
    const finish=()=>{dlg.close();settle()}
    layer.cancelPrompt=()=>{if(!busy&&opts.dismiss!==false)finish()}
    layer.isBusy=()=>busy
    layer.dispose=()=>{answer=null;finish()}
    dlg.addEventListener('close',settle,{once:true})
    dlg.addEventListener('cancel',e=>{if(busy)e.preventDefault()})
    dlg.addEventListener('click',e=>{
      if(!busy&&e.target.closest('[data-act=close]'))finish()
      e.stopPropagation()
    })
    form.addEventListener('submit',async e=>{
      e.preventDefault()
      if(busy||!confirm)return
      busy=true
      const submit=$('button[type=submit]',dlg)
      submit.disabled=true;submit.textContent=opts.progress||'处理中…'
      const data=new FormData(form),values=Object.fromEntries(data)
      const error=$('.form-error',form)
      error.textContent=''
      try{
        answer=opts.submit?(await opts.submit(values,data,form))??true:values
        finish()
      }catch(e){
        error.textContent=e.message||'操作未完成'
        submit.disabled=false;submit.textContent=confirm
      }finally{busy=false}
    })
    const focused=()=>!w||state.top===w&&!w.el.hidden
    if(focused())dlg.show()
    else dlg.open=true
    try{opts.ready?.(form,dlg)}catch(error){finish();throw error}
    const focus=$('input:not([type=checkbox]):not([type=hidden]),textarea,select',form)
    if(focused())(focus||$('button[type=submit]',form)||$('button',form))?.focus({preventScroll:true})
  })
}
export const view=(title,body,opts={})=>dialog(title,body,{ok:'关闭',cancel:false,...opts})
export const pre=text=>`<pre class="output">${esc(text)}</pre>`
export function copyText(text){
  if(navigator.clipboard)return navigator.clipboard.writeText(text).then(()=>notice('已复制'))
  const el=document.createElement('textarea');el.value=text;document.body.append(el);el.select()
  const ok=document.execCommand('copy');el.remove()
  if(ok)notice('已复制')
}
export function downloadURL(url){
  const link=document.createElement('a');link.href=url;link.download='';document.body.append(link);link.click();link.remove()
}
export function localDownload(name,payload,type='application/json'){
  const link=document.createElement('a'),url=URL.createObjectURL(new Blob([payload],{type}))
  link.href=url;link.download=name;document.body.append(link);link.click();link.remove()
  setTimeout(()=>URL.revokeObjectURL(url),2000)
}

export function closePopup(){
  $('#popup').hidden=true
  $('#popup').innerHTML=''
}
// Keep a single form and its unsaved fields while switching sections.
// If built-in validation fails, reveal the first offending field.
export function formTabs(form,initial,changed=()=>{}){
 const tabs=$$('[data-section]',form),panes=$$('[data-fields]',form)
 const show=name=>{
  if(!panes.some(p=>p.dataset.fields===name))return
  for(const pane of panes)pane.hidden=pane.dataset.fields!==name
  for(const b of tabs){
   const on=b.dataset.section===name
   b.classList.toggle('active',on)
   b.setAttribute('aria-pressed',String(on))
  }
  changed(name)
 }
 for(const b of tabs)b.onclick=()=>show(b.dataset.section)
 let invalid=false
 form.addEventListener('invalid',e=>{
  if(invalid)return
  invalid=true
  queueMicrotask(()=>{invalid=false})
  const pane=e.target.closest('[data-fields]')
  if(pane)show(pane.dataset.fields)
 },true)
 show(initial)
}
export function formNav(labels){
 return `<div class="tabs form-nav">${Object.entries(labels).map(([id,label])=>`<button type="button" data-section="${esc(id)}">${esc(label)}</button>`).join('')}</div>`
}

export function popup(html,anchor,handler,klass=''){
  const p=$('#popup')
  p.hidden=false;p.className=klass;p.innerHTML=html
  const rect=anchor.getBoundingClientRect?.()||{left:anchor.x,bottom:anchor.y,top:anchor.y}
  const x=Math.max(8,Math.min(rect.left,innerWidth-p.offsetWidth-8))
  let y=rect.bottom+7
  if(y+p.offsetHeight>innerHeight-8)y=Math.max(8,rect.top-p.offsetHeight-7)
  p.style.left=x+'px';p.style.top=y+'px'
  p.onclick=e=>{
    const b=e.target.closest('[data-act]')
    if(!b)return
    closePopup();attempt(()=>handler(b.dataset.act,b))
  }
}
export const menuItem=(id,ico,label,extra='')=>`<button data-act="${id}" ${extra}>${icon(ico,17)}${esc(label)}</button>`

export function register(id,title,size,render,adminOnly=false,options={}){
  state.apps.set(id,{id,title,size,render,adminOnly,...options})
}
const allowed=cfg=>admin()||!cfg.adminOnly
export function apps(){return [...state.apps.values()].filter(a=>!a.hidden&&allowed(a))}
export function mobile(){return innerWidth<=760}
function front(w){
  $$('.win.active').forEach(el=>el.classList.remove('active'))
  w.el.hidden=false
  w.el.classList.add('active')
  w.el.style.zIndex=++state.layer
  state.top=w
  updateDock()
  if(w.layers.length&&!w.el.contains(document.activeElement))$('dialog[open] button',w.layers.at(-1))?.focus({preventScroll:true})

}
function updateDock(){
  $$('#dock [data-app]').forEach(el=>{
    const w=el.dataset.app==='files'?fileWindows()[0]:state.windows.get(el.dataset.app)
    el.classList.toggle('open',!!w)
    el.classList.toggle('focused',!!w&&!w.el.hidden&&w===state.top)
  })
  document.dispatchEvent(new CustomEvent('windowchange'))
}
function reselect(){
 const items=[...state.windows.values()].filter(w=>!w.el.hidden)
 const top=items.sort((a,b)=>Number(b.el.style.zIndex)-Number(a.el.style.zIndex))[0]
 if(top)front(top)
 else{state.top=null;updateDock()}
}
export function hideAll(){
 for(const w of state.windows.values())w.el.hidden=true
 reselect()
}
function bounds(w){
 const a=$('#area'),maxW=a.clientWidth-18,maxH=a.clientHeight-12
 if(mobile()||w.el.classList.contains('maximized'))return
 w.el.style.width=Math.min(w.el.offsetWidth||w.width,maxW)+'px'
 w.el.style.height=Math.min(w.el.offsetHeight||w.height,maxH)+'px'
 w.el.style.left=Math.max(6,Math.min(w.el.offsetLeft,a.clientWidth-w.el.offsetWidth-6))+'px'
 w.el.style.top=Math.max(6,Math.min(w.el.offsetTop,a.clientHeight-w.el.offsetHeight-6))+'px'
}
function place(w){
 const primary=w.id==='dashboard'
 const a=$('#area'),offset=(state.windows.size%4)*19
 let width=Math.min(w.width,a.clientWidth-(innerWidth>960?144:30))
 let height=Math.min(w.height,a.clientHeight-46)
 let x=(a.clientWidth-width)*.43+offset,y=(a.clientHeight-height)*.47+offset*.45
 if(primary&&innerWidth>960){
   width=Math.min(890,Math.max(566,innerWidth*.57))
   height=Math.min(650,Math.max(510,innerHeight*.70),a.clientHeight-34)
   x=Math.min(Math.max(103,innerWidth*.108),innerWidth-width-14)
   y=(a.clientHeight-height)*.45
 }
 Object.assign(w.el.style,{width:Math.round(width)+'px',height:Math.round(height)+'px',left:Math.round(x)+'px',top:Math.round(y)+'px'})
 bounds(w)
}
function drag(w,bar){
 bar.addEventListener('pointerdown',e=>{
  if(e.target.closest('button')||e.button!==0||mobile()||w.el.classList.contains('maximized'))return
  const x=e.clientX-w.el.offsetLeft,y=e.clientY-w.el.offsetTop
  bar.setPointerCapture(e.pointerId)
  const move=e=>{
    const a=$('#area')
    w.el.style.left=Math.min(Math.max(4,e.clientX-x),a.clientWidth-w.el.offsetWidth-4)+'px'
    w.el.style.top=Math.min(Math.max(4,e.clientY-y),a.clientHeight-w.el.offsetHeight-4)+'px'
  }
  bar.addEventListener('pointermove',move)
  bar.addEventListener('lostpointercapture',()=>bar.removeEventListener('pointermove',move),{once:true})
 })
}
let fileInstance=1
export function fileWindows(){
 return [...state.windows.values()].filter(w=>w.id==='files').sort((a,b)=>Number(b.el.style.zIndex)-Number(a.el.style.zIndex))
}
export function openApp(id,params){
 closePopup()
 if(id==='home'){hideAll();return}
 // A shortcut and notification destination, never a separate application.
 if(id==='trash'||id==='sync')return openApp('files',{tab:id,section:params?.tab,reuse:true})
 let key=id
 if(id==='files'&&!params?.instance){
  const active=fileWindows().filter(w=>!w.layers.length)
  const reuse=params?.reuse&&(active.find(w=>w.fileTab===params.tab)||active[0])
  if(reuse)key=reuse.key
  else if(state.windows.has('files'))key='files-'+(++fileInstance)
 }
 if(id==='vnc'){
  if(!/^[a-z][a-z0-9_-]{0,30}$/.test(params?.name||''))return
  key='vnc-'+params.name
 }
 let w=state.windows.get(key)
 if(w){
  front(w)
  bounds(w)
  if(params&&!params.instance&&!w.layers.length)attempt(()=>w.navigate?.(params))
  if(!w.layers.length)w.focus?.()
  return w
 }
 const cfg=state.apps.get(id)
 if(!cfg||!allowed(cfg))return
 const title=id==='vnc'?'VNC · '+params.name:cfg.title
 const glyph=cfg.glyph||id
 const el=document.createElement('section')
 el.dataset.window=key
 el.className='win app-'+id
 el.setAttribute('aria-label',title)
 el.innerHTML=`<header class="titlebar"><div class="app-title">${tile(glyph,25)}<h1>${esc(title)}</h1></div><div class="title-tools">
 ${tool('refresh','刷新','reload')}<b></b>${tool('minus','最小化','minimize')}${tool('max','最大化','maximize')}${tool('close','关闭','closeWin')}</div></header>
 <div class="content">${loading()}</div>`
 $('#area').append(el)
 const body=$('.content',el)
 w={id,key,el,body,title,glyph,layers:[],width:cfg.size[0],height:cfg.size[1],clean:[],closed:false,
   html(html){if(!this.closed)body.innerHTML=html},
   setTitle(label){
    this.title=label;$('.titlebar h1',el).textContent=label;el.setAttribute('aria-label',label)
   },
   repeat(fn,ms){
    let t
    const tick=async()=>{
     if(this.closed)return
     try{if(!el.hidden&&!document.hidden)await fn()}catch{}
     finally{if(!this.closed)t=setTimeout(tick,ms)}
    }
    t=setTimeout(tick,ms)
    this.clean.push(()=>clearTimeout(t))
   },
   close(){
    if(this.closed)return
    if(this.layers.some(x=>x.isBusy()))return notice('请等待当前操作结束')
    this.closed=true
    for(const layer of this.layers.slice().reverse())layer.dispose()
    this.clean.forEach(fn=>fn())
    el.remove();state.windows.delete(key);reselect()
   },
   minimize(){el.hidden=true;reselect()},
   maximize(){
    const max=el.classList.toggle('maximized')
    const b=$('[data-act=maximize]',el)
    b.innerHTML=icon(max?'restore':'max');b.title=max?'还原':'最大化';b.setAttribute('aria-label',b.title)
    if(!max)bounds(this)
   },
   async reload(){
    try{if(this.refresh)await this.refresh();else await cfg.render(this,params)}
    catch(e){this.html(empty('无法加载','warn',e.message)+`<center>${action('重试','retry','refresh')}</center>`)}
   }
 }
 place(w)
 Object.assign(w,prompts(w))
 state.windows.set(key,w)
 front(w)
 el.addEventListener('pointerdown',()=>{if(w!==state.top)front(w)})
 const bar=$('.titlebar',el)
 bar.addEventListener('dblclick',e=>{if(!mobile()&&!e.target.closest('button'))w.maximize()})
 drag(w,bar)
 el.addEventListener('click',e=>{
  const b=e.target.closest('[data-act]')
  if(!b||b.disabled||!el.contains(b)||b.closest('dialog'))return
  const act=b.dataset.act
  if(act==='closeWin')w.close()
  else if(act==='minimize')w.minimize()
  else if(act==='maximize')w.maximize()
  else if(act==='reload'||act==='retry')attempt(()=>w.reload())
  else if(act==='open')openApp(b.dataset.open)
  else if(w.act)attempt(()=>w.act(act,b,e))
 })
 w.reload()
 return w
}

window.addEventListener('resize',()=>{closePopup();state.windows.forEach(w=>bounds(w))})
document.addEventListener('pointerdown',e=>{if(!e.target.closest('#popup,.popup-trigger'))closePopup()})
document.addEventListener('keydown',e=>{
 if(e.defaultPrevented||e.isComposing)return
 const top=state.top
 const layer=e.target.closest?.('.floating-prompt')||top?.layers.at(-1)
 if(e.key==='Escape'&&!$('#popup').hidden)closePopup()
 else if(e.key==='Escape'&&layer){e.preventDefault();layer.cancelPrompt()}
 else if(e.altKey&&e.key.toLowerCase()==='m'&&state.top){e.preventDefault();state.top.minimize()}
})
