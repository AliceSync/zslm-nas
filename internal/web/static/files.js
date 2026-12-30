import {$,$$,state,admin,demo,api as request,icon,esc,action,tool,popup,menuItem,notice,attempt,dialog,view,field,pre,hint,empty,loading,bytes,date,openApp,humanPath,join,parent,pathURL,downloadURL,copyText} from './core.js'
import {volumeUsage,sync} from './overview.js'
import {sendChunks,threshold} from './chunks.js'

const rights={1:'浏览',2:'读取',4:'新建',8:'修改',16:'删除'}
export const modes=n=>Object.entries(rights).filter(([bit])=>n&Number(bit)).map(x=>x[1]).join('、')||'无'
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
function browserFor(scope){
 const manage=scope==='admin'
 const api=(route,...args)=>request(route+(route.includes('?')?'&':'?')+'view='+scope,...args)
 const contentURL=(v,inline=false)=>'/api/'+(v.dir?'archive':'content')+'?path='+pathURL(v.path)+'&etag='+pathURL(v.etag)+(inline?'&inline=1':'')+'&view='+scope
 const entries=(p,cursor='')=>api('files?paged=1&path='+pathURL(p)+'&cursor='+pathURL(cursor))
 function pager(history,next){
  if(!next&&history.length===1)return ''
  return `<div class="file-pages">${tool('left','上一页','pagePrev',history.length<=1?'disabled':'')}<span>第 ${history.length} 页</span>${tool('right','下一页','pageNext',next?'':'disabled')}</div>`
 }
 const run=(action,path='',extra={})=>api('files',{action,path,...extra})
 const canRead=v=>Boolean(v.rights&2)
 const canAdd=v=>v.path!=='/'&&Boolean(v.rights&4)
 const removable=v=>parent(v.path)!=='/'&&Boolean(v.rights&16)
 const sorted=(list,mode)=>[...list].sort((a,b)=>
  Number(b.dir)-Number(a.dir)||(mode==='time'?b.modified.localeCompare(a.modified):mode==='size'?b.size-a.size:a.name.localeCompare(b.name,'zh-CN',{numeric:true})))

 function pathField(title,name,value='',mode='dir',required=true){
  return `<div class="path-field">${field(title,name,value,'text',(required?'required ':'')+'placeholder="/local/…"')}${action('选择','pick','folder','','data-mode="'+mode+'" data-key="'+name+'"')}</div>`
 }
 function bindPaths(form){
  $$('[data-act=pick]',form).forEach(b=>b.onclick=async()=>{
   const input=form.elements.namedItem(b.dataset.key)
   const p=await picker(b.dataset.mode,input.value)
   if(p){input.value=p;input.dispatchEvent(new Event('change'))}
  })
 }
 function picker(mode='dir',initial='/'){
  const file=mode==='iso'||mode==='any'
  let current=initial||'/'
  if(mode==='iso'&&current.toLowerCase().endsWith('.iso'))current=parent(current)
  let chosen=''
  return dialog(mode==='iso'?'选择安装镜像':mode==='any'?'选择文件或目录':'选择目录',
  '<div class="pick-area"></div><div class="pick-path codebox"></div>',{
   ok:'选择',ready(form){
    const body=$('.pick-area',form),show=$('.pick-path',form)
    let n=0
    const load=async (p,history=[''])=>{
     const stamp=++n
     body.innerHTML=loading()
     try{
      const data=await entries(p,history.at(-1))
      if(stamp!==n)return
      current=p;chosen=mode==='iso'?'':p;show.textContent=chosen||'请选择 .iso 文件'
      const files=data.items.filter(v=>v.dir||file&&(mode!=='iso'||ext(v)==='iso'))
      body.innerHTML=`<div class="line">${tool('left','上一级','up',p==='/'?'disabled':'')}<strong class="clip">${esc(p)}</strong>${pager(history,data.next)}${tool('home','根目录','root')}</div><div class="pick-list">${files.map((v,i)=>`<button type="button" data-num="${i}">${fileIcon(v)}<span class="clip">${esc(v.name)}</span>${v.dir?icon('right',15):''}</button>`).join('')||empty(mode==='iso'?'没有镜像或子目录':'没有子目录')}</div>`
      body.onclick=e=>{
       const b=e.target.closest('button');if(!b)return
       if(b.dataset.act==='pageNext'&&data.next)return load(p,[...history,data.next])
       if(b.dataset.act==='pagePrev'&&history.length>1)return load(p,history.slice(0,-1))
       if(b.dataset.act==='up')return load(parent(p))
       if(b.dataset.act==='root')return load('/')
       const v=files[Number(b.dataset.num)]
       if(!v)return
       if(v.dir)return load(v.path)
       chosen=v.path;show.textContent=chosen
       $$('.selected',body).forEach(x=>x.classList.remove('selected'));b.classList.add('selected')
      }
     }catch(e){
      if(p!=='/')return load('/')
      body.innerHTML=empty('读取失败','warn',e.message)
     }
    }
    load(current)
   },submit(){
    if(!chosen||chosen==='/'&&mode==='dir')throw Error('请先选择可用目录或文件')
    return chosen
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
  <dt>上次修改</dt><dd>${date(v.modified)}</dd><dt>有效权限</dt><dd>${modes(v.rights)}</dd></dl>
  <div class="toolbar">${action('复制路径','path','copy')}${canRead(v)&&!v.dir?action('SHA-256','hash','shield'):''}
  ${canRead(v)?action(v.dir?'下载 ZIP':'下载','download','download'):''}</div><div class="codebox" hidden></div>`
  return view('属性',html,{ready:form=>{
    form.addEventListener('click',e=>{
     const b=e.target.closest('[data-act]');if(!b)return
     if(b.dataset.act==='path')attempt(()=>copyText(v.path))
     if(b.dataset.act==='download')downloadURL(contentURL(v))
     if(b.dataset.act==='hash')attempt(async()=>{
      const out=$('.codebox',form);out.hidden=false;out.textContent='正在计算…'
      try{out.textContent=(await run('sha256',v.path,{etag:v.etag})).sha256}catch(e){out.textContent=e.message}
     })
    })
  }})
 }

 function uploadFile(file,p,progress,setAbort){
  return new Promise((resolve,reject)=>{
   const xhr=new XMLHttpRequest()
   xhr.open('PUT','/api/files?view='+scope+'&path='+pathURL(p))
   xhr.setRequestHeader('X-ZSLM-NAS','1');xhr.setRequestHeader('X-CSRF-Token',state.me.csrf)
   xhr.upload.onprogress=e=>progress(e.loaded)
   xhr.onabort=()=>reject(Error('上传已取消'))
   xhr.onerror=()=>reject(Error('上传连接中断'))
   xhr.onload=()=>{
    if(xhr.status===200)resolve()
    else{let msg;try{msg=JSON.parse(xhr.responseText).error}catch{}reject(Error(msg||'上传失败'))}
   }
   setAbort(()=>xhr.abort());xhr.send(file)
  })
 }
 async function uploads(input,dest){
  const list=[...input]
  if(!list.length)return
  let stop=false,abort=()=>{}
  const total=list.reduce((n,f)=>n+f.size,0)
  const large=list.some(f=>f.size>=threshold)
  const results=[]
  let resolve
  const done=new Promise(r=>resolve=r)
  const job=dialog('正在上传',`<b class="clip upload-name"></b><progress value="0" max="1"></progress><small class="upload-meta"></small><small class="upload-phase"></small>${large?hint('16 MiB 以上的文件支持分块校验。中断后可在同一会话中选择原文件续传，暂存内容保留 30 分钟。'):''}<div class="uploads"></div>`,{
   ok:'完成',cancel:large?'停止并保留分块':'停止上传',
   ready:async(form,dlg)=>{
    const submit=$('[type=submit]',form),cancel=$('footer [data-act=close]',form)
    submit.disabled=true
    const cancelAll=()=>{stop=true;abort()}
    dlg.addEventListener('close',cancelAll)
    let count=0,bytesDone=0
    for(const f of list){
     if(stop)break
     $('.upload-name',form).textContent=f.name
     const progress=n=>{
      $('progress',form).value=total?(bytesDone+n)/total:1
      $('.upload-meta',form).textContent=`${count+1} / ${list.length}   ·   ${bytes(bytesDone+n)} / ${bytes(total)}`
     }
     progress(0)
     const phase=label=>$('.upload-phase',form).textContent=label
     phase('')
     try{
      const send=f.size>=threshold?sendChunks:uploadFile
      await send(f,join(dest,f.name),progress,a=>abort=a,phase,api)
     }
     catch(e){results.push(f.name+' · '+e.message)}
     count++;bytesDone+=f.size
    }
    resolve()
    if(stop)return
    if(!results.length){dlg.close();notice(`已上传 ${count} 个文件`);return}
    $('.upload-name',form).textContent=`成功 ${count-results.length} 个，失败 ${results.length} 个`
    $('.upload-phase',form).textContent=''
    $('.uploads',form).textContent=results.join('\n')
    submit.disabled=false;cancel.hidden=true
   }
  })
  await Promise.all([job,done])
 }

 async function files(w,params={}){
  const home=state.overview?.home||state.me.home
  const rootTitle=manage?'全部存储':'我的文件'
  let vols=[]
  let dir=params.path||(manage?'/':home||'/'),data=null,list=[],selected=new Set(),search='',mode=localStorage.getItem('fileLayout')||'list'
  let serial=0,sort='name',limit=150,pages=[''],paused=[]
  function selection(){return list.filter(v=>selected.has(v.path))}
  const icons=v=>fileIcon(v)
  const reload=()=>go(dir,search)
  async function go(path,word='',history=['']){
   const n=++serial
   w.body.setAttribute('aria-busy','true')
   w.body.inert=true
   if(!data)w.html(loading())
   let current,found,pending,root
   try{
    ;[current,pending,root]=await Promise.all([entries(path,history.at(-1)),api('uploads'),path==='/'?null:entries('/')])
    if(n!==serial||w.closed)return
    if(word)found=await api('search?path='+pathURL(path)+'&q='+pathURL(word))
   }catch(e){
    if(n!==serial||w.closed)return
    if(!data&&path!=='/'&&[403,404].includes(e.status)){
     notice('目录不可用，已返回可访问的存储位置',true)
     return go('/')
    }
    throw e
   }
   finally{if(n===serial){w.body.removeAttribute('aria-busy');w.body.inert=false}}
   if(n!==serial||w.closed)return
   vols=(root||current).items
   dir=path;search=word;data=current;pages=history;paused=pending;selected.clear();limit=150
   list=sorted(found?.items||current.items,sort)
   if(found?.limited)notice('搜索已到上限，请缩小范围')
   draw()
  }
  function draw(){
   const add=canAdd(data.current)
   const crumb=dir.split('/').slice(1).filter(Boolean).map((part,i,arr)=>{
     const p='/'+arr.slice(0,i+1).join('/')
     return icon('right',13)+`<button data-act="goto" data-path="${esc(p)}">${esc(humanPath(p))}</button>`
   }).join('')
   const volumeBar=vols.map(v=>{
    const usage=volumeUsage(v)
    return `<button class="place ${dir.startsWith(v.path+'/')||dir===v.path?'active':''}" data-act="goto" data-path="${esc(v.path)}">${icon('disk',18)}<span class="clip">${esc(humanPath(v.path))}</span><div class="meter"><i style="width:${usage.percent}%"></i></div></button>`
   }).join('')
   w.html(`<div class="split browser">
    <aside class="nav">
     <button class="${dir==='/'?'active':''}" data-act="goto" data-path="/">${icon('home')}${rootTitle}</button>
     ${!manage&&home?`<button class="${dir===home?'active':''}" data-act="goto" data-path="${esc(home)}">${icon('user')}个人目录</button>
     <button class="quota-chip" data-act="usage">${icon('info',15)}${state.overview?.quota?'配额 '+bytes(state.overview.quota):'容量用量'}</button>`:''}
     <label>存储位置</label>${volumeBar}<hr>
     <button data-act="showTrash">${icon('trash')}回收站</button>
    </aside>
    <div class="file-main">
     <div class="crumbs">${tool('up','上一级','up',dir==='/'?'disabled':'')}<div><button data-act="goto" data-path="/">${rootTitle}</button>${crumb}</div>
      <label class="finder">${icon('search',16)}<input placeholder="搜索文件" type="search" value="${esc(search)}" aria-label="搜索文件"></label>
     </div>
     <div class="toolbar file-tools">
      ${add?action('上传','upload','upload','primary compact')+action('新建文件夹','mkdir','folderplus','compact')+tool('file','新建文本','new'):''}
      <input type="file" multiple hidden>
      <div class="selected-tools"></div>
      <div class="spread"></div>
      <select aria-label="排序" class="sort">${Object.entries({name:'名称',time:'时间',size:'大小'}).map(([k,v])=>`<option value="${k}" ${k===sort?'selected':''}>${v}</option>`).join('')}</select>
      ${tool(mode==='list'?'grid':'list',mode==='list'?'网格视图':'列表视图','layout')}
     </div>
     ${search?`<div class="search-note">“${esc(search)}” 的搜索结果${action('退出搜索','clear','close','flat compact')}</div>`:''}
     <div class="file-scroll" tabindex="0" aria-label="文件列表"></div>
     <footer><span class="totals"></span>${!search?pager(pages,data.next):''}${paused.length?action('待续传 '+paused.length,'partials','upload','flat compact'):`<span class="page-tip">${!search&&(data.next||pages.length>1)?'仅排序当前页':dir==='/'?'存储卷':add?'可写入':'受限访问'}</span>`}</footer>
     <div class="drop" hidden>${icon('upload',40)}放开以上传文件</div>
    </div>
   </div>`)
   drawFiles()
   $('input[type=file]',w.body).onchange=e=>attempt(()=>send(e.target.files))
   const find=$('input[type=search]',w.body)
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
    const name=esc(parent(v.path)==='/'?humanPath(v.path):v.name)
    if(mode==='grid')return `<div ${attr} class="file-grid-cell" title="${esc(v.path)}">
     <input type="checkbox" aria-label="选择 ${name}" data-act="mark">
     <button data-act="browse" type="button">${fileIcon(v,true)}<span>${name}</span></button>${tool('more','更多操作','menu')}</div>`
    return `<tr ${attr}>
     <td><input data-act="mark" type="checkbox" aria-label="选择 ${name}"></td>
     <td><button data-act="browse" class="file-name" title="${esc(v.path)}">${icons(v)}<span class="stack-info"><strong>${name}</strong>${search?'<small>'+esc(parent(v.path))+'</small>':''}</span></button></td>
     <td>${v.dir?'—':bytes(v.size)}</td><td class="file-time">${date(v.modified)}</td>
     <td>${tool('more','更多操作','menu')}</td></tr>`
   }).join('')
   body.innerHTML=!list.length?empty(search?'没有匹配的文件':'此目录为空','folder',canAdd(data.current)?'可拖入文件，或使用上方按钮上传。':''):
    (mode==='grid'?`<div class="file-grid">${rows}</div>`:`<table class="file-list"><thead><tr><th><input type="checkbox" aria-label="全选当前页" data-act="markAll"></th><th>名称</th><th>大小</th><th class="file-time">修改时间</th><th></th></tr></thead><tbody>${rows}</tbody></table>`)+
    (list.length>limit?`<div class="load-more">${action('显示更多 · 余下 '+(list.length-limit)+' 项','more','','flat')}</div>`:'')
   mark()
   body.oncontextmenu=e=>{
    e.preventDefault()
    const row=e.target.closest('[data-file]')
    if(row)menu(e,list[Number(row.dataset.file)])
    else if(canAdd(data.current))popup(menuItem('upload','upload','上传文件')+menuItem('mkdir','folderplus','新建文件夹')+menuItem('new','file','新建文本'),e,act=>w.act(act))
   }
  }
  function mark(){
   $$('[data-file]',w.body).forEach(el=>{
    const yes=selected.has(list[Number(el.dataset.file)].path)
    el.classList.toggle('selected',yes);$('input',el).checked=yes
   })
   const all=$('[data-act=markAll]',w.body)
   if(all){all.checked=selected.size===Math.min(limit,list.length);all.indeterminate=!!selected.size&&!all.checked}
   const items=selection()
   $('.totals',w.body).textContent=selected.size?`已选 ${selected.size} / ${list.length} 项`:`${!search&&(data.next||pages.length>1)?'本页':'共'} ${list.length} 项`
   const tools=$('.selected-tools',w.body)
   tools.innerHTML=items.length?
    (items.every(canRead)&&!items.some(v=>parent(v.path)==='/')?tool('copy','批量复制','copy'):'')+
    (items.every(v=>removable(v)&&canRead(v))?tool('move','批量移动','move'):'')+
    (items.every(removable)?tool('trash','移到回收站','trash'):'')+
    (items.length===1&&canRead(items[0])?tool('download','下载','download'):''):''
  }
  async function send(input){
   const path=dir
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
       if(done)dlg.close()
      })
     }
    }
   })
   if(selectedFile)await uploads([selectedFile],parent(selectedJob.path))
   if(!w.closed)await reload()
  }
  function menu(anchor,v){
   const movable=removable(v),regular=parent(v.path)!=='/'
   const html=(v.dir||canRead(v)?menuItem('browse',v.dir?'folder':'eye',v.dir?'打开':'查看'):'')+
     (canRead(v)?menuItem('download','download',v.dir?'下载 ZIP':'下载'):'')+
     (manage&&!v.dir&&ext(v)==='iso'?menuItem('install','vm','安装虚拟机'):'')+
     (regular&&canRead(v)?'<hr>'+menuItem('copy','copy','复制到…'):'')+
     (movable&&canRead(v)?menuItem('move','move','移动到…')+menuItem('rename','edit','重命名'):'')+
     (movable?menuItem('trash','trash','移到回收站','class="danger"'):'')+
     '<hr>'+menuItem('detail','info','属性与校验')+(manage?menuItem('acl','shield','权限设置'):'')
   popup(html,anchor,act=>itemAction(act,[v]))
  }
  async function itemAction(act,items){
   const v=items[0];if(!v)return
   if(act==='browse')return v.dir?go(v.path):preview(v,reload,list)
   if(act==='detail')return detail(v)
   if(act==='download')return downloadURL(contentURL(v))
   if(act==='acl')return openApp('policy',{path:v.path})
   if(act==='install')return openApp('vm',{path:v.path})
   if(act==='rename'){
    const saved=await dialog('重命名',field('新名称','name',v.name,'text','required'),{ok:'保存',submit:x=>run('move',v.path,{etag:v.etag,to:join(parent(v.path),x.name)})})
    if(saved)await reload()
    return
   }
   const del=act==='trash',label=del?'移到回收站':act==='move'?'移动':'复制'
   const body=`<p>${items.length===1?esc(v.name):'已选择 '+items.length+' 项'}</p>`+(del?
    hint('移动后可从回收站恢复。已关联授权规则的目录会被保护。','warning'):
    pathField('目标目录','target',dir==='/'?'':dir)+hint('同名文件不会被覆盖。跨卷请使用复制。'))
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
  w.act=async(act,b)=>{
   const idx=b?.closest('[data-file]')?.dataset.file
   const v=idx!=null?list[Number(idx)]:null
   switch(act){
    case 'showTrash':return openApp('trash',{admin:manage})
    case 'usage':{
     const q=await request('quota')
     return view('个人目录用量',`<div class="card stack"><b class="selectable">${esc(q.home)}</b><strong>${bytes(q.used)} / ${q.quota?bytes(q.quota):'无限额'}</strong>
     ${q.quota?`<progress max="${q.quota}" value="${Math.min(q.used+q.reserved,q.quota)}"></progress>`:''}
     <small>待完成上传预留 ${bytes(q.reserved)} · 已用量含回收站</small></div>`)
    }
    case 'partials':return pendingUploads()
    case 'up':return go(parent(dir))
    case 'goto':return go(b.dataset.path)
    case 'clear':return go(dir)
    case 'layout':mode=mode==='list'?'grid':'list';localStorage.setItem('fileLayout',mode);draw();return
    case 'pageNext':if(data.next)return go(dir,'',[...pages,data.next]);break
    case 'pagePrev':if(pages.length>1)return go(dir,'',pages.slice(0,-1));break
    case 'more':{const y=$('.file-scroll',w.body).scrollTop;limit+=150;drawFiles();$('.file-scroll',w.body).scrollTop=y;return}
    case 'menu':return menu(b,v)
    case 'choose':case 'mark':if(selected.has(v.path))selected.delete(v.path);else selected.add(v.path);mark();return
    case 'markAll':selected=new Set(b.checked?list.slice(0,limit).map(x=>x.path):[]);mark();return
    case 'upload':$('input[type=file]',w.body).click();return
    case 'new':case 'mkdir':{
     const folder=act==='mkdir'
     const done=await dialog(folder?'新建文件夹':'新建文本',
      field('名称','name',folder?'':'笔记.txt','text','required')+(folder?'':'<label class="field"><span>内容</span><textarea rows="8" name="body"></textarea></label>'),
      {ok:'创建',submit:async x=>{
       const p=join(dir,x.name)
       return folder?run('mkdir',p):api('files?path='+pathURL(p),x.body,{method:'PUT',raw:true})
      }})
     if(done)await reload()
     return
    }
    default:return itemAction(act,v?[v]:selection())
   }
  }
  w.refresh=reload
  w.navigate=({path})=>path?go(path):reload()
  await reload()
 }

 async function trash(w){
  let list=[],history=[''],next='',request=0
  const load=async(stack=[''])=>{
   const ticket=++request
   const page=await api('trash?paged=1&cursor='+pathURL(stack.at(-1)))
   if(ticket!==request)return
   history=stack;next=page.next||'';list=page.items
   w.html(`<div class="page"><div class="section-title"><div><h2>${manage?'全部回收站':'我的回收站'}</h2><small>本页 ${list.length} 项 · 还原时不会覆盖同名文件</small></div>${pager(history,next)}${admin()?action(manage?'只看个人':'管理全部','toggleTrash','users'):''}${action('打开文件管理','open','folder','','data-open="'+(manage?'adminfiles':'files')+'"')}</div>
   ${list.length?`<div class="table-wrap adapt"><table><thead><tr><th>名称与原始位置</th><th>删除时间</th><th>操作人</th><th></th></tr></thead>
   <tbody>${list.map((v,i)=>`<tr data-key="${i}"><td><div class="line">${fileIcon({...v,name:v.path})}<div class="stack-info" title="${esc(v.path)}"><strong>${esc(v.path.split('/').pop())}</strong><small>${esc(parent(v.path))}</small></div></div></td>
   <td data-label="删除时间">${date(v.time)}</td><td data-label="操作人">${esc(v.user)}</td>
   <td class="actions"><div class="toolbar">${action('还原','restore','undo','compact')}${tool('trash','永久删除','purge')}</div></td></tr>`).join('')}</tbody></table></div>`:empty('回收站是空的','trash')}
   </div>`)
  }
  w.act=async(act,b)=>{
   if(act==='pageNext'&&next)return load([...history,next])
   if(act==='pagePrev'&&history.length>1)return load(history.slice(0,-1))
   if(act==='toggleTrash')return w.navigate({admin:!manage})
   if(!['purge','restore'].includes(act))return
   const v=list[Number(b.closest('tr').dataset.key)],del=act==='purge'
   const done=await dialog(del?'永久删除':'还原文件',`<p class="selectable">${esc(v.path)}</p>`+
     (del?hint('文件及其内容将永久删除。请输入 PURGE 确认。','warning')+field('确认短语','confirm','','text','required'):hint('恢复至原始位置。如果原目录已不存在，请先重建目录。')),
    {danger:del,ok:del?'永久删除':'还原',submit:x=>run(act,'',{id:v.id,confirm:x.confirm||''})})
   if(done){await load();await state.windows.get(manage?'adminfiles':'files')?.refresh?.();sync(true)}
  }
  w.refresh=()=>load()
  w.navigate=p=>{if(p&&Object.hasOwn(p,'admin')){request++;return trashView(w,p)}return load()}
  await load()
 }

 return {files,trash,picker,pathField,bindPaths,mediaType,playFromListing}
}
const personal=browserFor('personal'),management=browserFor('admin')
export const files=personal.files,adminFiles=management.files
export const {picker,pathField,bindPaths,mediaType,playFromListing}=browserFor('')
async function trashView(w,params){
 return (admin()&&params?.admin?management:personal).trash(w)
}
export {trashView as trash}
