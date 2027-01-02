import {prompts,$,$$,state,demo,api as request,icon,esc,action,tool,popup,menuItem,notice,attempt,field,pre,hint,empty,loading,bytes,date,openApp,humanPath,poolName,poolTitle,select,join,parent,pathURL,downloadURL,copyText} from './core.js'
import {mountList} from './pages.js'
import {quotaCards,showQuotas} from './quota.js'
import {archive,operations} from './file-jobs.js'
import {volumeUsage,sync} from './overview.js'
import {transferCenter,uploadBatch,transferring,discarded} from './transfers.js'

import {pinItems,pinCommand,shortcutMenu} from './shortcuts.js'
import {folderAccess,modes} from './folder-access.js'
export {modes}
const clipboards=new Map()
window.addEventListener('sessionending',()=>clipboards.clear())
function fileChanged(...parents){
 for(const w of state.windows.values())for(const p of new Set(parents))if(p)w.onTransfer?.(p)
}
// Selective searches can return an empty batch with a continuation. Advance
// serially with a short pause, capped at eight requests per user action.
async function visiblePage(read,cursor,signal,visible=()=>true){
 for(let i=0;;i++){
  signal.throwIfAborted()
  const data=await read(cursor)
  signal.throwIfAborted()
  if(!data.next||i===7||data.items.some(visible))return data
  if(data.next===cursor)throw Error('列表位置未变化，请刷新目录。')
  cursor=data.next
  await new Promise(done=>setTimeout(done,100))
 }
}
const ext=v=>v.name.split('.').pop().toLowerCase()
function kind(v){
 if(v.dir)return 'folder'
 const x=ext(v)
 if(['png','gif','jpg','jpeg','webp','avif'].includes(x))return 'picture'
 if(['mp4','webm','mov','m4v','mkv'].includes(x))return 'video'
 if(['flac','mp3','ogg','wav','aac','m4a','opus'].includes(x))return 'music'
 if(['md','txt','log','csv','json','go','ini','yaml','toml','js','html','css','xml','sh','conf','ts','py'].includes(x))return 'code'
 if(['zip','xz','tar','gz','7z','rar'].includes(x))return 'archive'
 if(x==='iso')return 'disk'
 return 'file'
}
function fileIcon(v,large=false){
 const k=kind(v)
 if(v.dir)return `<svg aria-hidden="true" class="file-folder ${large?'large':''}" viewBox="0 0 56 46"><path d="M2 8q0-5 6-5h12l6 6h22q6 0 6 6v21q0 6-6 6H8q-6 0-6-6Z" fill="#f5a53a"/><rect x="5" y="12" width="46" height="24" rx="3" fill="#fff4d6"/><path d="M1 20q0-4 5-4h44q5 0 5 4l-2 17q-1 6-7 6H10q-6 0-7-6Z" fill="#ffca54"/><path d="M5 18h46" stroke="#ffe58d" stroke-width="2" stroke-linecap="round"/></svg>`
 return `<span class="file-pic ${k} ${large?'large':''}">${icon(k,large?32:18)}</span>`
}

// Each window retains its own server-side file principal, including for
// previews, drag-and-drop, the target picker and resumable uploads.
function browserFor(scope,owner){
 const {dialog,view}=prompts(owner)
 const manage=scope==='admin'
 const jobs=operations(scope,owner,{pathField,bindPaths})
 const api=(route,...args)=>request(route+(route.includes('?')?'&':'?')+'view='+scope,...args)
 const contentURL=(v,inline=false)=>'/api/'+(v.dir?'archive':'content')+'?path='+pathURL(v.path)+'&etag='+pathURL(v.etag)+(inline?'&inline=1':'')+'&view='+scope
 const entries=(p,cursor='',signal)=>api('files?paged=1&path='+pathURL(p)+'&cursor='+pathURL(cursor),undefined,{signal})
 function pager(history,next){
  if(!next&&history.length===1)return ''
  return `<div class="file-pages">${tool('left','上一页','pagePrev',history.length<=1?'disabled':'')}<span>第 ${history.length} 页</span>${tool('right','下一页','pageNext',next?'':'disabled')}</div>`
 }
 const run=async(action,path='',extra={})=>{
  const result=await api('files',{action,path,...extra})
  if(action==='trash'){
   for(const w of state.windows.values())w.onTrashChange?.(parent(path))
  }else if(['mkdir','move','copy'].includes(action))fileChanged(parent(path),extra.to&&parent(extra.to))
  return result
 }
 const canRead=v=>Boolean(v.rights&2)
 const canAdd=v=>v.path!=='/'&&Boolean(v.rights&4)
 const removable=v=>parent(v.path)!=='/'&&Boolean(v.rights&16)
 const sorted=(list,mode)=>[...list].sort((a,b)=>
  Number(b.dir)-Number(a.dir)||(mode==='time'?b.modified.localeCompare(a.modified):mode==='size'?b.size-a.size:a.name.localeCompare(b.name,'zh-CN',{numeric:true})))

 function pathField(title,name,value='',mode='dir',required=true){
  return `<div class="path-field">${field(title,name,value,'text',(required?'required ':'')+'placeholder="/存储池/…"')}${action('选择','pick','folder','','data-mode="'+mode+'" data-key="'+name+'"')}</div>`
 }
 function bindPaths(form,options){
  $$('[data-act=pick]',form).forEach(b=>b.onclick=async()=>{
   const input=form.elements.namedItem(b.dataset.key)
   const p=await picker(b.dataset.mode,input.value,options?.directory?.(b.dataset.key))
   if(p){input.value=p;input.dispatchEvent(new Event('change'))}
  })
 }
 function picker(mode='dir',initial='/',scope){
  const read=scope?.entries||((p,cursor,word,signal)=>api('files?paged=1&path='+pathURL(p)+'&cursor='+pathURL(cursor)+'&pick='+mode+'&q='+pathURL(p==='/'?'':word),undefined,{signal}))
  const file=mode==='iso'||mode==='any'
  const root=scope?.root||'/'
  const inside=p=>root==='/'||p===root||p.startsWith(root+'/')
  let current=initial&&inside(initial)?initial:root,entry
  if(mode==='iso'&&current.toLowerCase().endsWith('.iso'))current=parent(current)
  let chosen='',allowed=true
  return dialog(scope?.title||(mode==='iso'?'选择安装镜像':mode==='any'?'选择文件或目录':'选择目录'),
  `<label class="pick-filter">${icon('search',16)}<input type="search" placeholder="搜索当前层名称" aria-label="搜索当前层名称" maxlength="255"></label>
   <div class="pick-area"></div><div class="pick-path codebox"></div>${scope?.help?`<small>${esc(scope.help)}</small>`:''}`,{
   ok:'选择',ready(form,dlg){
    const body=$('.pick-area',form),show=$('.pick-path',form)
    const finder=$('.pick-filter input',form)
    let n=0,pending,timer
    const stop=()=>{clearTimeout(timer);pending?.abort();n++}
    dlg.addEventListener('close',stop,{once:true})
    const load=async (p,history=[''],word='')=>{
     stop()
     if(!form.isConnected)return
     if(!inside(p))p=root
     const stamp=n
     pending=new AbortController()
     if(finder.value!==word)finder.value=word
     chosen='';entry=null;allowed=false;show.textContent=''
     body.innerHTML=loading()
     try{
      const {signal}=pending
      const visible=v=>(v.dir||file&&(mode!=='iso'||ext(v)==='iso')&&(!scope?.accept||scope.accept(v)))&&
       (p!=='/'||!word||(v.name+' '+humanPath(v.path)).toLowerCase().includes(word.trim().toLowerCase()))
      const data=await visiblePage(cursor=>read(p,cursor,word,signal),history.at(-1),signal,visible)
      if(stamp!==n||!form.isConnected)return
      current=p;chosen=mode==='iso'||scope?.fileOnly?'':p;entry=data.current
      allowed=!scope?.need||(data.current.rights&scope.need)===scope.need
      show.textContent=allowed?(chosen||(mode==='iso'?'请选择 .iso 文件':'请选择文件')):p+' · 当前权限不足，可继续选择下级目录'
      const files=data.items.filter(visible)
      body.innerHTML=`<div class="line">${tool('left','上一级','up',p===root?'disabled':'')}<strong class="clip" title="${esc(p)}">${esc(p)}</strong>${pager(history,data.next)}${tool('home','根目录','root')}</div><div class="pick-list">${files.map((v,i)=>`<button type="button" data-num="${i}" title="${esc(v.path)}">${fileIcon(v)}<span class="clip">${esc(p==='/'&&humanPath(v.path)!==v.name?humanPath(v.path)+' · '+v.name:v.name)}</span>${v.dir?icon('right',15):''}</button>`).join('')||empty(data.next?'本批无匹配项，请翻到下一页':word?'没有匹配的名称':mode==='iso'?'没有镜像或子目录':file?'没有可选择的文件或目录':'没有子目录')}</div>`
      body.onclick=e=>{
       const b=e.target.closest('button');if(!b)return
       if(b.dataset.act==='pageNext'&&data.next)return load(p,[...history,data.next],word)
       if(b.dataset.act==='pagePrev'&&history.length>1)return load(p,history.slice(0,-1),word)
       if(b.dataset.act==='up')return load(parent(p))
       if(b.dataset.act==='root')return load(root)
       const v=files[Number(b.dataset.num)]
       if(!v)return
       if(v.dir)return load(v.path)
       entry=v;chosen=v.path;show.textContent=chosen
       $$('.selected',body).forEach(x=>x.classList.remove('selected'));b.classList.add('selected')
      }
     }catch(e){
      if(stamp!==n||!form.isConnected)return
      if(e.status===409&&history.length>1){
       notice('列表已变化，已返回第一页',true)
       return load(p,[''],word)
      }
      if(p!==root&&!word&&history.length===1&&[403,404].includes(e.status))return load(root)
      body.innerHTML=empty('读取失败','warn',e.message)
     }
    }
    finder.oninput=e=>{
     if(e.isComposing)return
     stop();chosen='';allowed=false;show.textContent='';body.innerHTML=loading()
     timer=setTimeout(()=>load(current,[''],finder.value),320)
    }
    finder.oncompositionend=()=>finder.oninput({isComposing:false})
    finder.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing){e.preventDefault();load(current,[''],finder.value)}}
    load(current)
   },submit(){
    if(!chosen||chosen==='/'&&mode==='dir')throw Error('请先选择可用目录或文件')
    if(!allowed)throw Error('所选用户在此目录缺少必要权限')
    return scope?.returnEntry?entry:chosen
   }
  })
 }

 function mediaType(v){
  const k=kind(v)
  return !v.dir&&canRead(v)&&['music','video','picture'].includes(k)?k:''
 }
 function playFromListing(entries,i){
  const first=entries[i],k=first&&mediaType(first)
  if(!k)throw Error('没有可播放的文件')
  return mediaPreview(first,entries,k)
 }
 function mediaPreview(first,group,k){
  const items=group.filter(v=>kind(v)===k&&canRead(v))
  if(!items.some(v=>v.path===first.path))items.push(first)
  let idx=items.findIndex(v=>v.path===first.path)
  const tag={music:'audio',video:'video',picture:'img'}[k]
  let player
  const multi=items.length>1
  const cover=k==='music'?`<div class="play-cover">${icon('music',64)}<strong></strong></div>`:''
  const controls=`<div class="space-between wrap"><small class="play-meta"></small><div class="toolbar">
  ${multi?tool('left','上一个','prev')+tool('right','下一个','next'):''}
  ${action('下载','download','download','compact')}</div></div>`
  const list=multi?`<label class="field"><span>当前列表</span><select name="track">${items.map((v,i)=>`<option value="${i}">${esc(v.name)}</option>`).join('')}</select></label>`:''
  const panel=`${cover}<div class="play-slot"></div><div class="play-fail" hidden>${hint('浏览器无法播放此文件，可能是编码不受支持或读取权限已更改。可以尝试下载原文件。','warning')}</div>${controls}${list}`
  const stop=()=>{
   if(!player)return
   player.onended=player.onerror=null
   if(tag!=='img'){player.pause();player.removeAttribute('src');player.load()}
   player.remove()
  }
  return view(first.name,panel,{wide:true,ready:form=>{
   const sel=$('select',form)
   const show=(i,play=false)=>{
    stop()
    idx=(i+items.length)%items.length
    const v=items[idx]
    if(sel)sel.value=idx
    $('.play-fail',form).hidden=true
    $('header h2',form).textContent=v.name
    $('.play-meta',form).textContent=`${idx+1} / ${items.length} · ${bytes(v.size)}`
    player=document.createElement(tag)
    player.className='preview-media'
    player.onerror=()=>{$('.play-fail',form).hidden=false}
    if(tag==='img')player.alt=v.name
    else{
     player.controls=true;player.preload='metadata';player.playsInline=true
     if(k==='music')$('.play-cover strong',form).textContent=v.name
     player.onended=()=>{if(idx+1<items.length)show(idx+1,true)}
    }
    $('.play-slot',form).append(player)
    player.src=contentURL(v,true)
    if(play&&tag!=='img')player.play().catch(()=>{})
   }
   if(sel)sel.onchange=()=>show(Number(sel.value),true)
   form.addEventListener('click',e=>{
    const act=e.target.closest('[data-act]')?.dataset.act
    if(act==='prev'||act==='next')show(idx+(act==='prev'?-1:1),true)
    if(act==='download')downloadURL(contentURL(items[idx]))
   })
   show(idx)
  }}).finally(()=>{stop()})
 }

 async function preview(v,reload,list){
  if(!canRead(v))throw Error('无读取权限')
  const k=kind(v),url=contentURL(v,true)
  if(['picture','video','music'].includes(k))return mediaPreview(v,list,k)
  if(k==='code'&&v.size<=2*1024*1024){
   const resp=await api('content?inline=1&path='+pathURL(v.path)+'&etag='+pathURL(v.etag),undefined,{response:true})
   if(Number(resp.headers.get('content-length'))>2*1024*1024){await resp.body?.cancel();throw Error('文件过大，请下载后查看')}
   let text
   try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await resp.arrayBuffer())}catch{throw Error('仅能编辑 UTF-8 编码的文本')}
   const writable=!!(v.rights&8)
   const etag=(resp.headers.get('etag')||'').replaceAll('"','')
   if(!etag)throw Error('缺少文件版本信息')
   const saved=await dialog(v.name,
    `<textarea aria-label="文件内容" class="editor" name="body" spellcheck="false" ${writable?'':'readonly'}></textarea>
    <div class="space-between"><small>UTF-8 · ${bytes(v.size)} · ${writable?'可编辑':'只读'}</small>${action('下载原文件','download','download','compact')}</div>`,
    {ok:writable?'保存修改':'关闭',wide:true,cancel:writable?'取消':false,ready:form=>{
     $('textarea',form).value=text
     $('[data-act=download]',form).onclick=()=>downloadURL(contentURL(v))
    },submit:async values=>{
     if(!writable)return false
     const body=text.includes('\r\n')?values.body.replaceAll('\n','\r\n'):values.body
     await api('files?path='+pathURL(v.path)+'&etag='+pathURL(etag),body,{method:'PUT',raw:true})
     return true
    }})
   if(saved){notice('已保存');await reload()}
   return
  }
  return detail(v)
 }
 async function detail(v){
  const html=`<div class="line">${fileIcon(v,true)}<h2>${esc(v.name)}</h2></div>
  <dl class="kv"><dt>位置</dt><dd>${esc(v.path)}</dd><dt>类型</dt><dd>${v.dir?'目录':esc(ext(v).toUpperCase())+' 文件'}</dd>
  ${!v.dir?`<dt>文件大小</dt><dd>${bytes(v.size)} · ${v.size.toLocaleString()} 字节</dd>`:''}
  ${manage&&v.dir?`<dt>目录所有者</dt><dd>${esc(v.owner||'系统管理')}</dd>`:''}<dt>上次修改</dt><dd>${date(v.modified)}</dd><dt>有效权限</dt><dd>${modes(v.rights)}</dd></dl>
  <div class="toolbar">${action('复制路径','path','copy')}${canRead(v)&&!v.dir?action('SHA-256','hash','shield'):''}
  ${canRead(v)?action(v.dir?'统计大小':'校验与比对',v.dir?'size':'checksum',v.dir?'info':'shield')+action(v.dir?'下载 ZIP':'下载','download','download'):''}</div><div class="codebox" hidden></div>`
  return view('属性',html,{ready:form=>{
    form.addEventListener('click',e=>{
     const b=e.target.closest('[data-act]');if(!b)return
     if(b.dataset.act==='path')attempt(()=>copyText(v.path))
     if(b.dataset.act==='download')downloadURL(contentURL(v))
     if(['size','checksum'].includes(b.dataset.act))attempt(()=>jobs.run(b.dataset.act,[v]))
     if(b.dataset.act==='hash')attempt(async()=>{
      const out=$('.codebox',form);out.hidden=false;out.textContent='正在计算…'
      try{out.textContent=(await run('sha256',v.path,{etag:v.etag})).sha256}catch(e){out.textContent=e.message}
     })
    })
  }})
 }

 const uploads=(input,dest)=>uploadBatch(input,dest,scope,owner)

 async function files(w,params={}){
  let home=state.overview?.home||state.me.home
  let homes=state.overview?.homes||state.me.homes||[]
  let stack=[],future=[],center,oldScroll=0
  const aggregate=()=>!manage&&dir==='/'
  const target=()=>aggregate()?homes.find(v=>v.path===home&&canAdd(v))?.path||homes.find(canAdd)?.path:dir
  const record=()=>({dir,search,scroll:$('.file-scroll',w.body)?.scrollTop||0})
  const setTab=name=>{
   if(w.fileTab==='files')oldScroll=$('.file-scroll',w.body)?.scrollTop||0
   if(center){center.closed=true;center.clean.forEach(fn=>fn());center=null}
   w.fileTab=name
   const label=name==='usage'?'容量限制':name==='sync'?'同步状态':name==='trash'?'回收站':dir==='/'?'全部位置':dir
   w.setTitle(rootTitle+' · '+label)
  }
  const rootTitle=manage?'全部存储':'我的文件'
  let vols=[]
  const volumeState={}
  let dir=params.path||'/',data=null,list=[],selected=new Map(),search='',mode=localStorage.getItem('fileLayout')||'list'
  let serial=0,sort='name',limit=150,pages=[''],paused=[]
  function selection(){return [...selected.values()]}
  const icons=v=>fileIcon(v)
  let bin=params.tab==='trash'
  const render=html=>w.html(`<div class="file-space">
   <nav class="file-tabs" aria-label="文件视图">
    <button data-act="showFiles" aria-pressed="${!bin&&!center}">${icon('folder',16)}${rootTitle}</button>
    <button data-act="showTrash" aria-pressed="${bin}">${icon('trash',16)}回收站</button>
    <button data-act="sync" aria-pressed="${w.fileTab==='sync'}">${icon('sync',16)}同步状态</button>
    ${manage?'':`<button data-act="usage" aria-pressed="${w.fileTab==='usage'}">${icon('disk',16)}容量限制</button>
    <button class="file-new-window" title="新建文件窗口" aria-label="新建文件窗口" data-act="newWindow">${icon('plus',17)}</button>`}
   </nav>${html}</div>`)
  async function showQuota(){
   if(manage)return
   const ticket=++serial,ctl=new AbortController()
   resetChange();bin=false
   setTab('usage')
   w.body.inert=w.layers.length>0;w.body.removeAttribute('aria-busy')
   center={closed:false,clean:[()=>ctl.abort()],refresh:showQuota,act:a=>{if(a==='reloadQuota')return showQuota()}}
   render(loading())
   try{
    const info=await request('quota?view=pools',undefined,{signal:ctl.signal})
    if(ticket!==serial||w.closed)return
    render(`<div class="page file-quota"><div class="section-title"><div><h2>各存储池容量限制</h2>
     <small>每个池单独计量，包含回收站和他人写入本目录的文件。实际可写空间还受存储池剩余容量限制。</small></div>
     ${action('刷新','reloadQuota','refresh','compact')}</div>${quotaCards()}</div>`)
    showQuotas(w.body,info,state.me.user,ctl.signal)
   }catch(e){if(ticket===serial&&!w.closed)render(empty('无法获取配额','warn',e.message))}
  }
  async function showSync(section){
   if(center&&w.fileTab==='sync')return section?center.navigate({tab:section}):center.refresh()
   serial++;resetChange();bin=false
   w.body.inert=w.layers.length>0;w.body.removeAttribute('aria-busy')
   setTab('sync')
   center={closed:false,clean:[],dialog:w.dialog,jobResult:j=>j.scope===scope?jobs.result(j):browserFor(j.scope,w).jobs.result(j),html(html){if(!this.closed)this.body.innerHTML=html},
    repeat(fn,ms){let timer
     const poll=async()=>{try{if(!this.closed&&!w.el.hidden&&!document.hidden)await fn()}finally{if(!this.closed)timer=setTimeout(poll,ms)}}
     timer=setTimeout(poll,ms);this.clean.push(()=>clearTimeout(timer))
    }}
   render('<div class="sync-host"></div>')
   center.body=$('.sync-host',w.body)
   await transferCenter(center,{tab:section,scope})
  }
  w.clean.push(()=>{if(center){center.closed=true;center.clean.forEach(fn=>fn())}})
  let removed=[],binPages=[''],binNext=''
  async function showTrash(stack=['']){
   const ticket=++serial
   resetChange()
   setTab('trash');bin=true;removed=[]
   w.body.inert=w.layers.length>0
   w.body.removeAttribute('aria-busy')
   render(loading())
   try{
    const page=await api('trash?paged=1&cursor='+pathURL(stack.at(-1)))
    if(ticket!==serial||w.closed)return
    binPages=stack;binNext=page.next||'';removed=page.items
    render(`<div class="file-trash page" data-scope="${scope}">
     <div class="section-title wrap"><div><h2>${manage?'全部回收站':'我的回收站'}</h2>
      <small>${manage?'所有用户及共享服务':'仅显示本人删除且仍有权限的项目'} · 本页 ${removed.length} 项</small>
     </div>${pager(binPages,binNext)}</div>
     ${removed.length?`<div class="table-wrap adapt"><table>
     <thead><tr><th>名称与原始位置</th><th>删除时间</th><th>操作人</th><th></th></tr></thead>
     <tbody>${removed.map((v,i)=>`<tr data-key="${i}"><td><div class="line">${fileIcon({...v,name:v.path})}<div class="stack-info" title="${esc(v.path)}"><strong>${esc(v.path.split('/').pop())}</strong><small>${esc(parent(v.path))}</small></div></div></td>
      <td data-label="删除时间">${date(v.time)}</td><td data-label="操作人">${esc(v.user)}</td>
      <td class="actions"><div class="toolbar">${action('还原','restore','undo','compact')}${tool('trash','永久删除','purge')}</div></td></tr>`).join('')}</tbody>
     </table></div>`:empty('回收站是空的','trash')}
    </div>`)
   }catch(e){
    if(ticket!==serial||w.closed)return
    if(stack.length>1)return showTrash()
    render(empty('无法读取回收站','warn',e.message))
   }
  }
  async function trashAction(act,b){
   if(act==='pageNext'&&binNext)return showTrash([...binPages,binNext])
   if(act==='pagePrev'&&binPages.length>1)return showTrash(binPages.slice(0,-1))
   if(!['purge','restore'].includes(act))return
   const v=removed[Number(b.closest('tr')?.dataset.key)],del=act==='purge'
   if(!v)return
   const done=await dialog(del?'永久删除':'还原文件',`<p class="selectable">${esc(v.path)}</p>`+
    (del?hint('文件及其内容将永久删除。请输入 PURGE 确认。','warning')+field('确认短语','confirm','','text','required'):hint('恢复至原始位置，不会覆盖同名文件。如果原目录已不存在，请先重建目录。')),
    {danger:del,ok:del?'永久删除':'还原',submit:x=>run(act,'',{id:v.id,confirm:x.confirm||''})})
   if(done){
    await showTrash()
    for(const other of state.windows.values())if(other!==w)other.onTrashChange?.(parent(v.path))
    sync(true)
   }
  }
  const reload=()=>center?center.refresh():bin?showTrash():go(dir,search,[''],true)
  // Keep a single invalidation while a result dialog, search field or
  // in-flight request owns this window. Never replace an active editor.
  let changed,dirty=false
  function resetChange(){
   clearTimeout(changed)
   dirty=false
  }
  function scheduleChange(){
   if(!dirty||center||w.closed)return
   clearTimeout(changed)
   changed=setTimeout(()=>{
    if(!dirty||center||w.closed||w.layers.length||w.body.hasAttribute('aria-busy')||
       w.body.querySelector('input:focus,textarea:focus,[contenteditable]:focus'))return
    dirty=false
    attempt(reload)
   },360)
  }
  w.onPromptClosed=scheduleChange
  w.body.addEventListener('focusout',scheduleChange)
  w.onTrashChange=path=>{
   if(!bin)return w.onTransfer(path)
   dirty=true
   scheduleChange()
  }
  w.onTransfer=path=>{
   if(bin||center||w.closed)return
   const relevant=w.body.hasAttribute('aria-busy')||path===dir||
    (aggregate()?homes.some(v=>path===v.path||search&&path.startsWith(v.path+'/')):search&&path.startsWith(dir+'/'))
   if(relevant){dirty=true;scheduleChange()}
  }
  let reading
  w.clean.push(()=>{reading?.abort();resetChange();w.body.removeEventListener('focusout',scheduleChange)})
  async function go(path,word='',history=[''],retain=false,back=false,turn=false){
   resetChange()
   const old=record(),fromTab=!!center||bin
   if(center){setTab('files');data=null}
   const scroll=fromTab?oldScroll:retain?old.scroll:0
   const all=!manage&&path==='/'
   const n=++serial
   if(bin){bin=false;data=null;removed=[]}
   w.body.setAttribute('aria-busy','true')
   w.body.inert=true
   if(!data)render(loading())
   reading?.abort()
   const ctrl=reading=new AbortController(),signal=ctrl.signal
   let current,pending,root
   try{
    const read=cursor=>{
     const query='cursor='+pathURL(cursor)+'&q='+pathURL(word)
     return all?api('homes?'+query,undefined,{signal}):word?api('search?path='+pathURL(path)+'&'+query,undefined,{signal}):entries(path,cursor,signal)
    }
    const task=word?visiblePage(read,history.at(-1),signal):read(history.at(-1))
    ;[current,pending,root]=await Promise.all([task,api('uploads',undefined,{signal}),path==='/'&&!all&&!word?null:entries('/','',signal)])
   }catch(e){
    if(n!==serial||w.closed)return
    if(e.status===409&&history.length>1){
     notice('目录或权限发生变化，已返回第一页',true)
     selected.clear()
     return go(path,word,[''],false,true)
    }
    if(path!=='/'&&[403,404].includes(e.status)){
     data=null;list=[];selected.clear()
     notice('目录不可用，已返回可访问的存储位置',true)
     return go('/')
    }
    throw e
   }
   finally{if(n===serial){w.body.removeAttribute('aria-busy');w.body.inert=w.layers.length>0;scheduleChange()}}
   if(n!==serial||w.closed)return
   vols=(root||current).items
   if(all)homes=current.homes||[]
   else if(!manage)homes=state.overview?.homes||homes
   home=state.overview?.home||home
   if(!turn&&!back&&!fromTab&&data&&(path!==dir||word!==search)){stack.push(old);if(stack.length>80)stack.shift();future=[]}
   dir=path;search=word;data=current;pages=history;paused=pending.filter(j=>!transferring(scope,j.path));if(!retain){if(!turn)selected.clear();limit=150}
   list=sorted(current.items,sort)
   if(retain||turn){
    const here=new Map(list.map(v=>[v.path,v]))
    for(const [p,old] of selected){
     const now=here.get(p)
     if(now&&now.etag===old.etag)selected.set(p,now)
     else if(now||!turn)selected.delete(p)
    }
   }
   setTab('files')
   draw()
   if(scroll)$('.file-scroll',w.body).scrollTop=scroll
  }
  function draw(){
   const destination=target(),add=aggregate()?!!destination:canAdd(data.current)
   const myHome=homes.find(v=>dir===v.path||dir.startsWith(v.path+'/'))
   const crumb=dir.split('/').slice(1).filter(Boolean).map((part,i,arr)=>{
     const p='/'+arr.slice(0,i+1).join('/')
     if(myHome&&i<2)return ''
     if(myHome&&p===myHome.path)return icon('right',13)+`<button data-act="goto" data-path="${esc(p)}">${esc(poolName(arr[0]))} · ${esc(part)}</button>`
     return icon('right',13)+`<button data-act="goto" data-path="${esc(p)}">${esc(humanPath(p))}</button>`
   }).join('')
   const place=v=>{
    const usage=volumeUsage(v)
    const location=manage?v.path:homes.find(h=>h.path.split('/')[1]===v.name)?.path||v.path
    return `<button title="${esc(poolTitle(v.name))}" class="place ${dir.startsWith(v.path+'/')||dir===v.path?'active':''}" data-act="goto" data-path="${esc(location)}">${icon('disk',18)}<span class="clip">${esc(humanPath(v.path))}</span><div class="meter"><i style="width:${usage.percent}%"></i></div></button>`
   }
   render(`<div class="split browser">
    <aside class="nav">
     <button class="${dir==='/'?'active':''}" data-act="goto" data-path="/">${icon('home')}${rootTitle}</button>
     ${!manage&&homes.length?`<button class="${myHome?'active':''}" data-act="goto" data-path="${esc(homes.find(v=>v.path===home)?.path||homes[0].path)}">${icon('user')}首选目录</button>
`:''}
     <label>存储位置</label><div class="place-list"></div>
     ${manage?'':'<hr><label>授权目录</label><div class="share-list"></div>'}
    </aside>
    <div class="file-main">
     <div class="crumbs">${tool('left','后退','back',stack.length?'':'disabled')}${tool('right','前进','forward',future.length?'':'disabled')}${tool('up','上一级','up',dir==='/'?'disabled':'')}<div><button data-act="goto" data-path="/">${rootTitle}</button>${aggregate()?`<small>全部位置 · ${esc(state.me.user)}</small>`:crumb}</div>
      <label class="finder">${icon('search',16)}<input placeholder="搜索文件" type="search" maxlength="255" value="${esc(search)}" aria-label="搜索文件"></label>
     </div>
     <div class="toolbar file-tools">
      ${add?action('上传','upload','upload','primary compact')+action('新建文件夹','mkdir','folderplus','compact')+tool('file','新建文本','new'):''}
      ${add?tool('copy','粘贴','paste',clipboards.has(scope)?'':'disabled'):''}
      <input type="file" multiple hidden>
      <div class="selected-tools"></div>
      <div class="spread"></div>
      ${dir!=='/'?tool('pin','当前目录快捷方式','folder-pin'):''}
      ${manage&&dir!=='/'?tool('shield','当前目录权限','folder-access'):''}
      <select aria-label="排序" class="sort">${Object.entries({name:'名称',time:'时间',size:'大小'}).map(([k,v])=>`<option value="${k}" ${k===sort?'selected':''}>${v}</option>`).join('')}</select>
      ${tool(mode==='list'?'grid':'list',mode==='list'?'网格视图':'列表视图','layout')}
     </div>
     ${search?`<div class="search-note">“${esc(search)}” 的搜索结果${action('退出搜索','clear','close','flat compact')}</div>`:''}
     <div class="file-scroll" tabindex="0" aria-label="文件列表"></div>
     <footer><span class="totals"></span>${pager(pages,data.next)}${paused.length?action('待续传 '+paused.length,'partials','upload','flat compact'):`<span class="page-tip">${!search&&(data.next||pages.length>1)?'仅排序当前页':aggregate()?destination?'写入 '+esc(poolName(destination.split('/')[1])):'全部位置':dir==='/'?'存储卷':add?'可写入':'受限访问'}</span>`}</footer>
     <div class="drop" hidden>${icon('upload',40)}放开以上传文件</div>
    </div>
   </div>`)
   mountList($('.place-list',w.body),{items:vols,label:'搜索存储池',size:8,state:volumeState,search:v=>poolTitle(v.name),render:place,after:page=>{
    if(!manage)$('.share-list',w.body).innerHTML=page.map(({v})=>`<button data-act="goto" title="${esc(poolTitle(v.name))}" data-path="${esc(v.path)}">${icon('folder',16)}<span class="clip">${esc(humanPath(v.path))}</span></button>`).join('')
   }})
   drawFiles()
   $('input[type=file]',w.body).onchange=e=>attempt(()=>send(e.target.files))
   const find=$('.finder input[type=search]',w.body)
   find.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing)attempt(()=>go(dir,find.value.trim()))}
   find.onsearch=()=>{if(search&&!find.value)attempt(()=>go(dir))}
   $('.sort',w.body).onchange=e=>{sort=e.target.value;list=sorted(list,sort);drawFiles()}
   const area=$('.file-main',w.body),drop=$('.drop',area)
   area.ondragover=e=>{e.preventDefault();if(add)drop.hidden=false}
   area.ondragleave=e=>{if(!area.contains(e.relatedTarget))drop.hidden=true}
   area.ondrop=e=>{e.preventDefault();drop.hidden=true;if(add)attempt(()=>send(e.dataTransfer.files))}
   const crumbs=$('.crumbs>div',area);crumbs.scrollLeft=crumbs.scrollWidth
  }
  function drawFiles(){
   const body=$('.file-scroll',w.body)
   const rows=list.slice(0,limit).map((v,i)=>{
    const attr=`data-file="${i}" data-act="choose"`
    const attribution=aggregate()?`<small class="file-pool-label">${esc(poolName(v.path.split('/')[1]))}</small>`:v.dir&&manage?`<small class="file-owner">${esc(v.owner?'所有者 · '+v.owner:'系统管理')}</small>`:''
    const name=esc(parent(v.path)==='/'?humanPath(v.path):v.name)
    if(mode==='grid')return `<div ${attr} class="file-grid-cell" title="${esc(v.path)}">
     <input type="checkbox" aria-label="选择 ${name}" data-act="mark">
     <button data-act="browse" type="button">${fileIcon(v,true)}<span>${name}</span>${attribution}</button>${tool('more','更多操作','menu')}</div>`
    return `<tr ${attr}>
     <td><input data-act="mark" type="checkbox" aria-label="选择 ${name}"></td>
     <td><button data-act="browse" class="file-name" title="${esc(v.path)}">${icons(v)}<span class="stack-info"><strong>${name}</strong>${attribution}${search?'<small>'+esc(parent(v.path))+'</small>':''}</span></button></td>
     <td>${v.dir?(manage?tool('shield','目录权限','acl'):'—'):bytes(v.size)}</td><td class="file-time">${date(v.modified)}</td>
     <td>${tool('more','更多操作','menu')}</td></tr>`
   }).join('')
   body.innerHTML=!list.length?empty(search?data.next?'当前批次未找到匹配项，请翻页继续搜索':pages.length>1?'剩余项目没有匹配项':'没有匹配的文件':aggregate()&&!homes.length?'暂无可用的个人目录':'此目录为空','folder',search?'':aggregate()&&!homes.length?'请先创建或导入存储池，或联系管理员。':(aggregate()?target():canAdd(data.current))?'可拖入文件，或使用上方按钮上传。':''):
    (mode==='grid'?`<div class="file-grid">${rows}</div>`:`<table class="file-list"><thead><tr><th><input type="checkbox" aria-label="全选当前页" data-act="markAll"></th><th>名称</th><th>${manage?'大小 / 权限':'大小'}</th><th class="file-time">修改时间</th><th></th></tr></thead><tbody>${rows}</tbody></table>`)+
    (list.length>limit?`<div class="load-more">${action('显示更多 · 余下 '+(list.length-limit)+' 项','more','','flat')}</div>`:'')
   mark()
   body.oncontextmenu=e=>{
    e.preventDefault()
    const row=e.target.closest('[data-file]')
    if(row)menu(e,list[Number(row.dataset.file)])
    else if(aggregate()?target():canAdd(data.current))popup(menuItem('upload','upload','上传文件')+menuItem('mkdir','folderplus','新建文件夹')+menuItem('new','file','新建文本'),e,act=>w.act(act))
   }
  }
  function mark(){
   $$('[data-file]',w.body).forEach(el=>{
    const yes=selected.has(list[Number(el.dataset.file)].path)
    el.classList.toggle('selected',yes);$('input',el).checked=yes
   })
   const all=$('[data-act=markAll]',w.body)
   const count=list.slice(0,limit).filter(v=>selected.has(v.path)).length
   if(all){all.checked=count===Math.min(limit,list.length);all.indeterminate=count>0&&!all.checked}
   const items=selection()
   $('.totals',w.body).textContent=selected.size?`已选 ${selected.size} 项${selected.size>count?' · 其他页或折叠项 '+(selected.size-count):''}`:`${(data.next||pages.length>1)?'本页':'共'} ${list.length} 项`
   const tools=$('.selected-tools',w.body)
   tools.innerHTML=items.length?
    tool('close','清除全部选择','clearSelection')+
    (items.every(canRead)&&!items.some(v=>parent(v.path)==='/')?tool('copy','批量复制','copy'):'')+
    (items.every(v=>removable(v)&&canRead(v))?tool('move','批量移动','move'):'')+
    (items.every(canRead)?tool('archive','压缩','pack'):'')+
    (items.every(v=>!v.dir&&canRead(v))?tool('shield','计算校验值','checksum'):'')+
    (items.every(removable)?tool('trash','移到回收站','trash'):'')+
    (items.length===1&&canRead(items[0])?tool('download','下载','download'):''):''
  }
  const choosePool=()=>aggregate()&&homes.filter(canAdd).length>1
  const poolField=()=>choosePool()?select('目标存储池','home',Object.fromEntries(homes.filter(canAdd).map(v=>[v.path,poolTitle(v.path.split('/')[1])])),target()):''
  const destinationFor=title=>choosePool()?dialog(title,poolField(),{ok:'选择',submit:x=>x.home}):target()
  async function send(input){
   const path=await destinationFor('上传到')
   if(!path)return
   await uploads(input,path)
   if(!w.closed)await reload()
  }
  async function pendingUploads(){
   let selectedFile,selectedJob
   const html=paused.map((j,i)=>`<div class="card stack" data-item="${i}">
    <strong class="selectable">${esc(j.path)}</strong>
    <progress value="${j.offset}" max="${j.size}"></progress>
    <div class="space-between"><small>${bytes(j.offset)} / ${bytes(j.size)} · ${date(j.updated)}</small>
    <div class="toolbar">${action('选择原文件','resume','upload','primary compact')}${tool('trash','丢弃暂存文件','discard')}</div></div>
    <input type="file" hidden></div>`).join('')
   await dialog('待续传',hint('只保留本次登录的未完成上传。空闲 30 分钟、注销或服务器重启后需要重新上传。')+html,{
    ok:null,cancel:'关闭',wide:true,ready:(form,dlg)=>{
     for(const row of form.querySelectorAll('[data-item]')){
      const j=paused[Number(row.dataset.item)],pick=$('input',row)
      $('[data-act=resume]',row).onclick=()=>pick.click()
      pick.onchange=()=>{
       const f=pick.files[0]
       if(!f)return
       if(f.name!==j.path.split('/').at(-1)||f.size!==j.size){
        $('.form-error',form).textContent='名称或大小不一致，请选择原文件'
        pick.value='';return
       }
       selectedFile=f;selectedJob=j;dlg.close()
      }
      $('[data-act=discard]',row).onclick=()=>attempt(async()=>{
       const done=await dialog('丢弃暂存内容',`<p class="selectable">${esc(j.path)}</p>`+hint('仅移除此次上传的暂存数据。已发布的文件不会受到影响。','warning'),
        {ok:'丢弃',danger:true,submit:()=>api('uploads',{action:'cancel',id:j.id})})
       if(done){discarded(scope,j.id);dlg.close()}
      })
     }
    }
   })
   if(selectedFile)await uploads([selectedFile],parent(selectedJob.path))
   if(!w.closed)await reload()
  }
  const shortcut=v=>({app:manage?'adminfiles':'files',path:v.path})
  function menu(anchor,v){
   const movable=removable(v),regular=parent(v.path)!=='/'
   const html=(v.dir||canRead(v)?menuItem('browse',v.dir?'folder':'eye',v.dir?'打开':'查看'):'')+
     (canRead(v)?menuItem('download','download',v.dir?'下载 ZIP':'下载'):'')+
     (canRead(v)&&archive(v)?menuItem('preview','folder','预览与解压…'):'')+
     (canRead(v)?menuItem('pack','archive','压缩…')+menuItem(v.dir?'size':'checksum',v.dir?'info':'shield',v.dir?'统计大小':'校验与比对…'):'')+
     (v.dir&&!manage?menuItem('openWindow','folder','在新窗口打开'):'')+
     (v.dir?'<hr>'+pinItems(shortcut(v)):'')+
     (manage&&!v.dir&&ext(v)==='iso'?menuItem('install','vm','安装虚拟机'):'')+
     (regular&&canRead(v)?'<hr>'+menuItem('clip','copy','复制')+menuItem('copy','copy','复制到…'):'')+
     (movable&&canRead(v)?menuItem('move','move','移动到…')+menuItem('rename','edit','重命名'):'')+
     (movable?menuItem('trash','trash','移到回收站','class="danger"'):'')+
     '<hr>'+menuItem('detail','info','属性与校验')+(manage?menuItem('acl','shield','权限设置'):'')
   popup(html,anchor,act=>itemAction(act,[v]))
  }
  async function itemAction(act,items){
   const v=items[0];if(!v)return
   if(v.dir&&/^(un)?pin-/.test(act))return pinCommand(act,shortcut(v))
   if(act==='openWindow'&&v.dir&&!manage)return openApp('files',{path:v.path})
   if(act==='clip'){
    clipboards.set(scope,items.map(v=>({...v})))
    for(const instance of state.windows.values())instance.clipChanged?.(scope)
    notice('已复制 '+items.length+' 项，进入目标目录后粘贴');return
   }
   if(act==='browse')return v.dir?go(v.path):preview(v,reload,list)
   if(['pack','preview','size','checksum'].includes(act))return jobs.run(act,items)
   if(act==='detail')return detail(v)
   if(act==='download')return downloadURL(contentURL(v))
   if(act==='acl'&&manage){
    if(!v.dir)return openApp('policy',{path:v.path})
    if(await folderAccess(w,v))await reload()
    return
   }
   if(act==='install')return openApp('vm',{path:v.path})
   if(act==='rename'){
    const saved=await dialog('重命名',field('新名称','name',v.name,'text','required'),{ok:'保存',submit:x=>run('move',v.path,{etag:v.etag,to:join(parent(v.path),x.name)})})
    if(saved)await reload()
    return
   }
   const del=act==='trash',label=del?'移到回收站':act==='move'?'移动':'复制'
   const body=`<p>${items.length===1?esc(v.name):'已选择 '+items.length+' 项'}</p>`+(del?
    hint('移动后可从回收站恢复。已关联授权规则的目录会被保护。','warning'):
    pathField('目标目录','target',aggregate()?target()||'':dir==='/'?'':dir)+hint('同名文件不会被覆盖。跨卷请使用复制。'))
   const result=await dialog(label,body,{ok:label,danger:del,ready:bindPaths,submit:async x=>{
    const failed=[]
    for(const item of items){
     try{await run(act,item.path,{etag:item.etag,to:del?undefined:join(x.target,item.name)})}
     catch(e){failed.push(item.name+' · '+e.message)}
    }
    return failed
   }})
   if(result){
    await reload()
    if(result.length)await view('部分项目未完成',pre(result.join('\n')))
    else notice(label+'完成')
   }
  }
  w.clipChanged=view=>{const button=$('[data-act=paste]',w.body);if(button&&view===scope)button.disabled=false}
  const keys=e=>{
   if(state.top!==w||w.layers.length||w.closed||w.el.hidden||bin||center||!(e.ctrlKey||e.metaKey)||e.target.closest('input,textarea,select,[contenteditable]'))return
   const op=e.key.toLowerCase()
   if(op==='c'&&selection().length&&selection().every(canRead)){e.preventDefault();attempt(()=>itemAction('clip',selection()))}
   if(op==='v'&&clipboards.has(scope)&&target()&&(aggregate()||canAdd(data.current))){e.preventDefault();attempt(()=>w.act('paste'))}
  }
  document.addEventListener('keydown',keys)
  w.clean.push(()=>document.removeEventListener('keydown',keys))
  w.act=async(act,b)=>{
   if(act==='newWindow')return openApp('files',{path:dir})
   if(act==='usage')return showQuota()
   if(act==='sync')return showSync()
   if(act==='showTrash')return showTrash()
   if(act==='showFiles')return go(dir,search,pages,true)
   if(center)return center.act(act,b)
   if(bin)return trashAction(act,b)
   const idx=b?.closest('[data-file]')?.dataset.file
   const v=idx!=null?list[Number(idx)]:null
   switch(act){
    case 'folder-pin':return shortcutMenu(b,shortcut(data.current))
    case 'folder-access':return itemAction('acl',[data.current])
    case 'back':case 'forward':{
     const [from,to]=act==='back'?[stack,future]:[future,stack]
     const x=from.pop();if(!x)return
     to.push(record());await go(x.dir,x.search,[''],false,true)
     const body=$('.file-scroll',w.body);if(body)body.scrollTop=x.scroll;return
    }
    case 'paste':{
     const list=clipboards.get(scope)||[]
     const to=await destinationFor('粘贴到')
     if(!to)return
     const failed=[]
     for(const item of list)try{await run('copy',item.path,{etag:item.etag,to:join(to,item.name)})}catch(e){failed.push(item.name+' · '+e.message)}
     await reload()
     if(failed.length)await view('部分项目未完成',pre(failed.join('\n')))
     else notice('已粘贴 '+list.length+' 项')
     return
    }
    case 'partials':return pendingUploads()
    case 'up':return go(!manage&&homes.some(v=>v.path===dir)?'/':parent(dir))
    case 'goto':return go(b.dataset.path)
    case 'clear':return go(dir)
    case 'layout':mode=mode==='list'?'grid':'list';localStorage.setItem('fileLayout',mode);draw();return
    case 'pageNext':if(data.next)return go(dir,search,[...pages,data.next],false,false,true);break
    case 'pagePrev':if(pages.length>1)return go(dir,search,pages.slice(0,-1),false,false,true);break
    case 'more':{const y=$('.file-scroll',w.body).scrollTop;limit+=150;drawFiles();$('.file-scroll',w.body).scrollTop=y;return}
    case 'menu':return menu(b,v)
    case 'clearSelection':selected.clear();mark();return
    case 'choose':case 'mark':
     if(selected.has(v.path))selected.delete(v.path)
     else if(selected.size<1000)selected.set(v.path,v)
     else notice('一次最多选择 1000 项，请分批操作',true)
     mark();return
    case 'markAll':{
     const visible=list.slice(0,limit)
     if(b.checked&&selected.size+visible.filter(v=>!selected.has(v.path)).length>1000)notice('一次最多选择 1000 项，请分批操作',true)
     else for(const v of visible)b.checked?selected.set(v.path,v):selected.delete(v.path)
     mark();return
    }
    case 'upload':$('input[type=file]',w.body).click();return
    case 'new':case 'mkdir':{
     const folder=act==='mkdir'
     const done=await dialog(folder?'新建文件夹':'新建文本',
      poolField()+field('名称','name',folder?'':'笔记.txt','text','required')+(folder?'':'<label class="field"><span>内容</span><textarea rows="8" name="body"></textarea></label>'),
      {ok:'创建',submit:async x=>{
       const p=join(x.home||target(),x.name)
       const result=await (folder?run('mkdir',p):api('files?path='+pathURL(p),x.body,{method:'PUT',raw:true}))
       fileChanged(parent(p));return result
      }})
     if(done)await reload()
     return
    }
    default:return itemAction(act,v?[v]:selection())
   }
  }
  w.refresh=reload
  w.navigate=({path,tab,section})=>tab==='usage'&&!manage?showQuota():tab==='trash'?showTrash():tab==='sync'?showSync(section):path?go(path):tab==='files'?go(dir,search,pages,true):reload()
  await w.navigate(params)
 }

 return {files,picker,pathField,bindPaths,mediaType,playFromListing,jobs,entries,run}
}
// Reuse the directory UI without using a system or personal file route.
// The server reads every batch as the selected application instance.
export function pickGranted(w,root,initial,entries,options){
 if(!root||root==='/'||typeof entries!=='function')throw Error('请先指定授权目录')
 return browserFor('',w).picker(options.foldersOnly?'dir':'any',initial,{...options,root,entries,returnEntry:true})
}
export const grantBrowser=w=>browserFor('admin',w)
export const files=(w,p)=>browserFor('personal',w).files(w,p)
export const adminFiles=(w,p)=>browserFor('admin',w).files(w,p)
export const {picker,pathField,bindPaths,mediaType,playFromListing}=browserFor('')
