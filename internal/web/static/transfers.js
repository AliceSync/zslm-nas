import {$,$$,action,admin,api,attempt,popup,closePopup,openApp,bytes,date,empty,esc,hint,icon,join,notice,parent,pathURL,pill,state} from './core.js'
import {fileJobs,jobAction,jobCard,refreshJobs,runningJob} from './file-jobs.js'
import {sendChunks,threshold} from './chunks.js'

// File objects belong to this page, never to a particular application
// window. Only server-acknowledged chunks survive reloading the page.
const tasks=new Map(),observers=new Set()
let serial=0,running=0,signedOut=false
const live=t=>['sending','queued','pausing','cancelling'].includes(t.status)
const done=t=>['done','cancelled'].includes(t.status)
const labels={queued:'排队中',sending:'正在上传',pausing:'正在暂停',paused:'已暂停',cancelling:'正在取消',cancelled:'已取消',failed:'未完成',done:'已完成'}
const access=(scope,route,...args)=>api(route+(route.includes('?')?'&':'?')+'view='+scope,...args)
const active=(scope,path)=>[...tasks.values()].find(t=>t.scope===scope&&t.path===path&&!done(t))
export const transferring=(scope,path)=>{const t=active(scope,path);return t&&live(t)}
const request=t=>(route,...args)=>access(t.scope,route,...args)
const emit=()=>{
 const count=[...tasks.values()].filter(t=>!done(t)).length+[...fileJobs.values()].filter(runningJob).length
 const el=$('#file-count')
 if(el){el.hidden=!count;el.textContent=count>99?'99+':count}
 for(const paint of observers)paint()
}
window.addEventListener('file-jobs',emit)
function refreshFiles(t){
 for(const w of state.windows.values())w.onTransfer?.(parent(t.path))
}
function update(t,status,message=''){
 t.status=status;t.message=message
 if(done(t)){t.file=null;t.handle=''}
 if(status==='done')t.offset=t.size
 if(status==='cancelled')t.offset=0
 if(!live(t))refreshFiles(t)
 emit()
}
function add(scope,path,size){
 const t={key:++serial,scope,path,name:path.split('/').at(-1),size,offset:0,handle:'',status:'paused',message:''}
 tasks.set(t.key,t)
 while(tasks.size>150){
  const item=[...tasks.values()].find(done)
  if(!item)break
  tasks.delete(item.key)
 }
 return t
}
function enqueue(file,dest,scope){
 const path=join(dest,file.name)
 let t=active(scope,path)
 if(t&&live(t))throw Error('文件已在传输队列中')
 if(t&&t.size!==file.size&&t.handle)throw Error('暂存文件大小不同，请先在同步状态取消旧任务')
 if(!t)t=add(scope,path,file.size)
 t.size=file.size;t.file=file;t.status='queued';t.intent='';t.message=''
 return t
}

async function discard(t){
 const id=t.handle
 if(id){
  try{await request(t)('uploads',{action:'cancel',id})}
  catch(error){
   // A final PUT can win the race with cancellation. Receipt lookup
   // distinguishes it from a failed cancel. Never remove a published file.
   let receipt
   try{receipt=await request(t)('uploads?id='+encodeURIComponent(id))}catch{}
   if(receipt?.sha256){update(t,'done','已写入，取消请求到达较晚');return}
   throw error
  }
 }
 update(t,'cancelled')
}
export function discarded(scope,id){
 for(const t of tasks.values())if(t.scope===scope&&t.handle===id)update(t,'cancelled')
}
function control(t,op){
 if(done(t)||t.status==='cancelling'||t.status==='pausing'&&op==='pause')return
 if(op==='resume'){
  if(!t.file||live(t))return
  t.intent='';update(t,'queued');pump();return
 }
 if(!['pause','cancel'].includes(op))return
 t.intent=op
 if(t.status==='sending'||t.status==='pausing'){
  update(t,op==='pause'?'pausing':'cancelling')
  t.abort?.()
 }else if(op==='pause')update(t,'paused')
 else{
  update(t,'cancelling')
  discard(t).catch(e=>update(t,'failed','无法确认已丢弃分块，请刷新后复查。'+e.message))
 }
}
async function run(t){
 const progress=n=>{t.offset=n;emit()}
 const phase=s=>{t.message=s;emit()}
 const abort=fn=>{t.abort=fn;if(t.intent)fn()}
 update(t,'sending')
 try{
  if(t.size>0&&globalThis.crypto?.subtle){
   await sendChunks(t.file,t.path,progress,abort,phase,request(t),p=>{t.handle=p.id;t.offset=p.offset;emit()})
  }else{
   if(t.size>=threshold||t.handle)throw Error('分块续传需要 HTTPS 或本机环境')
   const ctl=new AbortController()
   abort(()=>ctl.abort())
   await request(t)('files?path='+pathURL(t.path),t.file,{method:'PUT',raw:true,signal:ctl.signal})
  }
  update(t,'done')
 }catch(error){
  if(t.intent==='cancel'){
   try{await discard(t)}catch(e){update(t,'failed','取消状态未确认，请刷新同步状态。'+e.message)}
  }else if(t.intent==='pause'){
   try{
    if(t.handle){
     const p=await request(t)('uploads?id='+encodeURIComponent(t.handle))
     if(p.sha256){update(t,'done');return}
     t.offset=p.offset
    }
    if(t.intent==='cancel')await discard(t)
    else update(t,'paused')
   }catch(e){update(t,'failed','无法核对已保留的分块。'+e.message)}
  }else{
   t.file=null
   update(t,'failed',error.message)
  }
 }finally{
  t.abort=null
  running--
  pump()
 }
}
function pump(){
 if(signedOut)return
 for(const t of tasks.values()){
  if(running>=2)return
  if(t.status!=='queued')continue
  running++;run(t)
 }
}
window.addEventListener('sessionending',()=>{
 signedOut=true
 for(const t of tasks.values()){t.abort?.();t.file=null}
 tasks.clear()
})
window.addEventListener('beforeunload',e=>{
 if(!signedOut&&!state.restarting&&[...tasks.values()].some(live)){e.preventDefault();e.returnValue=''}
})

// Closing the form or its parent leaves the queue running. Only the
// explicit cancel action asks the server to remove private staged files.
export async function uploadBatch(input,dest,scope,w){
 const files=[...input]
 if(!files.length)return
 if(files.length+[...tasks.values()].filter(t=>!done(t)).length>128)throw Error('待处理队列最多保留 128 个文件。请分批上传')
 const batch=[],issues=[]
 for(const file of files){
  try{batch.push(enqueue(file,dest,scope))}catch(e){issues.push(file.name+' · '+e.message)}
 }
 if(!batch.length)throw Error(issues.join('，'))
 let detach=()=>{},mode=''
 const total=batch.reduce((s,x)=>s+x.size,0)
 const promise=w.dialog('上传文件',`<div class="stack compact upload-batch">
  <b class="clip upload-name"></b><progress value="0" max="1"></progress>
  <small class="upload-meta"></small><small class="upload-phase"></small>
  <div class="toolbar wrap transfer-actions">${action('切换到后台','background','minus','compact tint')}${action('暂停并保留分块','pause','clock','compact')}${action('取消上传','cancel-upload','stop','compact danger')}</div>
  <div class="uploads"></div></div>`+
  hint('关闭窗口会继续上传。请保持网页打开。暂停的分块在本次登录中保留 30 分钟，取消会丢弃未完成的分块。'),
  {ok:'完成',cancel:false,ready:(form,dlg)=>{
   const submit=$('button[type=submit]',form)
   const paint=()=>{
    const current=batch.find(t=>t.status==='sending')||batch.find(live)
    const count=batch.filter(t=>t.status==='done').length
    const offset=batch.reduce((s,t)=>s+t.offset,0)
    $('.upload-name',form).textContent=current?.name||('已完成 '+count+' / '+batch.length+' 个文件')
    $('progress',form).value=total?offset/total:count===batch.length?1:0
    $('.upload-meta',form).textContent=bytes(offset)+' / '+bytes(total)+' · 已完成 '+count+' / '+batch.length
    $('.upload-phase',form).textContent=current?.message||labels[current?.status]||''
    $('.uploads',form).textContent=[...issues,...batch.filter(t=>t.status==='failed').map(t=>t.name+' · '+t.message)].join('\n')
    submit.disabled=!!current
    $('.transfer-actions',form).hidden=!current
    if(mode&&!current&&!batch.some(t=>t.status==='failed'))dlg.close()
   }
   $('[data-act=background]',form).onclick=()=>dlg.close()
   for(const op of ['pause','cancel']){
    $('[data-act='+ (op==='pause'?'pause':'cancel-upload')+']',form).onclick=()=>{
     mode=op
     for(const t of batch)if(!done(t)&&t.status!=='failed')control(t,op)
    }
   }
   observers.add(paint);detach=()=>observers.delete(paint)
   paint()
  },submit:()=>{if(batch.some(live))throw Error('上传仍在进行，可切换到后台')}})
 emit();pump()
 try{await promise}finally{detach()}
 if(batch.some(live)){
  notice('上传已转入后台，可在顶部「同步状态」查看')
  return
 }
 if(mode)notice(mode==='cancel'?'已取消未完成的上传':'已暂停，可在同步状态继续')
}

function transferCard(t){
 const busy=live(t),frozen=t.status==='pausing'||t.status==='cancelling'
 const canContinue=t.status==='paused'||t.status==='failed'
 return `<div class="card transfer-row" data-task="${t.key}">
  <div class="line"><span class="stack-info grow"><strong class="clip">${esc(t.name)}</strong><small class="clip selectable">${t.scope==='admin'?'文件管理':'我的文件'} · ${esc(t.path)}</small></span>
   ${pill(labels[t.status],t.status==='done'?'green':t.status==='failed'?'red':busy?'blue':'gray')}</div>
  ${done(t)?'':`<progress max="${t.size||1}" value="${t.offset}"></progress>`}
  <div class="space-between"><small class="job-progress">${bytes(t.offset)} / ${bytes(t.size)}</small>
   <div class="toolbar wrap">
   ${canContinue?action(t.file?'继续':'选择原文件',t.file?'resume':'pick-original','play','compact'):''}
   ${!frozen&&busy?action('暂停','pause','clock','compact'):''}
   ${!frozen&&!done(t)?action('取消并丢弃','cancel','stop','compact danger'):''}
   ${done(t)?action('移除记录','forget','close','flat compact'):''}
   </div></div>
  <small class="job-detail">${esc(t.message)}</small>
 </div>`
}

let recent=[],pending,warning='',lastLoaded=0
function loadTransfers(){
 if(!pending)pending=fetchTransfers().finally(()=>{lastLoaded=Date.now();pending=null})
 return pending
}
 async function fetchTransfers(){
  try{
   const scopes=admin()?['personal','admin']:['personal']
   // The reply can cross the final PUT, or a manual pause. A stale list
   // must never recreate a finished, cancelled or changed transfer.
   const seen=new Map([...tasks.values()].map(t=>[t.key,[t.status,t.handle]]))
   const data=await Promise.all([api('activity',undefined,{background:true}),...scopes.map(s=>access(s,'uploads',undefined,{background:true})),refreshJobs()])
   if(signedOut)return
   recent=data[0]
   scopes.forEach((scope,i)=>{
    const list=data[i+1]
    for(const t of tasks.values()){
     if(t.scope===scope&&seen.get(t.key)?.[0]===t.status&&seen.get(t.key)?.[1]===t.handle&&!live(t)&&t.handle&&!list.some(p=>p.id===t.handle)){
      t.handle='';t.file=null;t.status='failed';t.message='暂存分块已失效，重新上传前请检查目标目录'
     }
    }
    for(const p of list){
     let t=active(scope,p.path)
     if(!t){
      if([...seen.values()].some(([,handle])=>handle===p.id)||[...tasks.values()].some(old=>old.scope===scope&&old.path===p.path&&(!seen.has(old.key)||seen.get(old.key)[0]!==old.status)))continue
      t=add(scope,p.path,p.size)
     }else if(seen.get(t.key)?.[0]!==t.status||seen.get(t.key)?.[1]!==t.handle)continue
     if(!live(t)){t.handle=p.id;t.offset=p.offset;t.size=p.size}
    }
   })
   warning=''
  }catch(e){warning=e.message}
  finally{emit()}
 }

export async function transferCenter(w,params={}){
 let tab=params.tab==='history'||!params.tab&&![...tasks.values()].some(t=>!done(t))?'history':'queue'
 let stamp='',first=!params.tab,filter='all'
 function paint(){
  if(w.closed)return
  const matches=t=>filter==='all'||filter==='active'&&(!t.state?!done(t):runningJob(t))||filter==='finished'&&(!t.state?done(t):!runningJob(t))||filter===t.scope
  const jobs=[...fileJobs.values()].filter(matches).sort((a,b)=>Number(runningJob(b))-Number(runningJob(a))||Date.parse(b.started)-Date.parse(a.started))
  const body=[...tasks.values()].filter(matches).sort((a,b)=>Number(done(a))-Number(done(b))||b.key-a.key)
  const key=JSON.stringify([tab,warning,filter,jobs,tab==='history'?recent:body.map(t=>[t.key,t.status,!!t.file])])
  if(key===stamp){
   for(const item of $$('[data-task]',w.body)){
    const t=tasks.get(+item.dataset.task)
    if(!t)continue
    const progress=$('progress',item)
    if(progress)progress.value=t.offset
    $('.job-progress',item).textContent=bytes(t.offset)+' / '+bytes(t.size)
    $('.job-detail',item).textContent=t.message
   }
   return
  }
  stamp=key
  const scroll=w.body.scrollTop,count=body.filter(t=>!done(t)).length+jobs.filter(runningJob).length
  const activity=recent.map(r=>`<div class="file-event">
    ${icon('activity',18)}<span class="stack-info grow"><b>${esc(r.action)}</b><small class="selectable">${esc(r.target)}</small></span>
    <small>${date(r.at)}</small>${pill(r.ok?'成功':'失败',r.ok?'green':'red')}
   </div>`).join('')
  w.html(`<div class="page transfer-center">
   <div class="tabs"><button data-act="queue" class="${tab==='queue'?'active':''}">传输任务${count?' · '+count:''}</button>
    <button data-act="history" class="${tab==='history'?'active':''}">最近活动</button></div>
   ${warning.length?hint(warning,'warning'):''}
   ${tab==='queue'?`<div class="toolbar wrap">${Object.entries({all:'全部',active:'进行中',finished:'已结束',...(admin()?{personal:'我的文件',admin:'文件管理'}:{})}).map(([k,name])=>action(name,'filter-jobs','',filter===k?'compact tint':'compact flat','data-filter="'+k+'"')).join('')}</div>`+
    hint('上传可保留分块续传。服务端任务在当前登录会话内运行，结果最多保留 30 分钟。')+
    (jobs.filter(runningJob).map(j=>jobCard(j)).join('')+body.map(transferCard).join('')+jobs.filter(j=>!runningJob(j)).map(j=>jobCard(j)).join('')||empty('没有传输任务','upload')):`<small>我的文件活动 · 最近 100 条</small><div class="card">${activity||empty('暂无文件活动','clock')}</div>`}
  </div>`)
  w.body.scrollTop=scroll
 }
 async function load(){
  if(w.closed)return
  await loadTransfers()
  if(first&&([...tasks.values()].some(t=>!done(t))||fileJobs.size))tab='queue'
  first=false;paint()
 }
 observers.add(paint)
 w.clean.push(()=>observers.delete(paint))
 w.refresh=load
 w.navigate=async p=>{first=false;tab=p.tab==='history'?'history':'queue';w.body.scrollTop=0;paint();await load()}
 w.act=async(op,b)=>{
  if(op==='queue'||op==='history')return w.navigate({tab:op})
  if(op==='filter-jobs'){filter=b.dataset.filter;paint();return}
  if(op.startsWith('job-')){
   const j=fileJobs.get(b.closest('[data-job]')?.dataset.job)
   if(j)return op==='job-result'?w.jobResult(j):jobAction(j,op.slice(4))
   return
  }
  const t=tasks.get(Number(b.closest('[data-task]')?.dataset.task))
  if(!t)return
  if(op==='forget'&&done(t)){tasks.delete(t.key);emit();return}
  if(op==='pick-original'){
   const input=document.createElement('input')
   input.type='file'
   input.onchange=()=>attempt(async()=>{
    const file=input.files?.[0]
    if(!file||w.closed)return
    if(file.name!==t.name||file.size!==t.size)throw Error('名称或大小不同，请选择原文件')
    await uploadBatch([file],parent(t.path),t.scope,w)
   })
   input.click()
  }else control(t,op)
 }
 paint()
 w.repeat(()=>{if(Date.now()-lastLoaded>7500)return load()},9000)
 await load()
}

// The top bar is an observer of the existing queue. It never creates
// transfers or file windows until the user explicitly opens the full view.
function summary(){
 const rows=[...tasks.values()].sort((a,b)=>Number(done(a))-Number(done(b))||b.key-a.key)
 const jobs=[...fileJobs.values()].sort((a,b)=>Number(runningJob(b))-Number(runningJob(a))||Date.parse(b.started)-Date.parse(a.started)),count=jobs.filter(runningJob).length+rows.filter(t=>!done(t)).length
 const active=rows.filter(t=>!done(t)),total=active.reduce((n,t)=>n+t.size,0),offset=active.reduce((n,t)=>n+t.offset,0)
 return `<header class="space-between"><strong>同步状态</strong>${pill(count?count+' 项待完成':'空闲',count?'blue':'gray')}</header>
 ${total?`<progress max="${total}" value="${offset}"></progress><small>${bytes(offset)} / ${bytes(total)}</small>`:''}
 ${warning?hint(warning,'warning'):''}
 <div class="sync-summary">${jobs.slice(0,3).map(j=>jobCard(j,true)).join('')}${rows.slice(0,4).map(t=>`<div class="line" data-task="${t.key}">
  <div class="stack-info grow"><b class="clip">${esc(t.name)}</b><small>${esc(labels[t.status])} · ${bytes(t.offset)} / ${bytes(t.size)}</small></div>
  ${['queued','sending'].includes(t.status)?action('暂停','pause','clock','compact'):t.status==='paused'&&t.file?action('继续','resume','play','compact'):''}
 </div>`).join('')||(!jobs.length&&!recent.length?'<small>暂无文件活动</small>':'')}
 ${recent.slice(0,3).map(v=>`<div class="line"><span class="stack-info grow"><b class="clip">${esc(v.action)} · ${esc(v.target)}</b><small>${date(v.at)}</small></span>${pill(v.ok?'成功':'失败',v.ok?'green':'red')}</div>`).join('')}</div>
 <footer>${action('查看全部','all','right','compact tint')}</footer>`
}
const popupVisible=()=>!$('#popup').hidden&&$('#popup').classList.contains('sync-popup')
observers.add(()=>{if(popupVisible())$('#popup').innerHTML=summary()})
export function transferPopup(anchor){
 if(popupVisible()){closePopup();return}
 popup(summary(),anchor,(op,b)=>{
  if(op==='all')return openApp('sync')
  if(op==='job-cancel')return jobAction(fileJobs.get(b.closest('[data-job]')?.dataset.job),'cancel')
  const t=tasks.get(Number(b.closest('[data-task]')?.dataset.task))
  if(t&&['pause','resume'].includes(op))control(t,op)
  transferPopup(anchor)
 },'sync-popup')
 if(Date.now()-lastLoaded>1000)loadTransfers()
}
