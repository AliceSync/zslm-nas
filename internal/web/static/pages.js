import {$,esc,icon} from './core.js'

function listBar(controls, label, term){
 controls.className='window-list-bar'
 controls.innerHTML=`<label>${icon('search',15)}<input type="search" placeholder="${esc(label)}" aria-label="${esc(label)}" value="${esc(term)}" autocomplete="off" maxlength="255"></label>
 <div class="line"><small aria-live="polite"></small><span data-jump hidden></span><button type="button" title="上一页" aria-label="上一页">${icon('left',16)}</button>
 <button type="button" title="下一页" aria-label="下一页">${icon('right',16)}</button></div>`
 const input=$('input',controls),[prev,next]=controls.querySelectorAll('button')
 input.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing)e.preventDefault()}
 return {input,prev,next,jump:$('[data-jump]',controls),count:$('small',controls)}
}

// Offer page entry only for counted lists. File-system cursors deliberately
// remain sequential: skipping unknown batches would miss sparse matches.
export function pageNumber(slot,start,size,total,go){
 const last=Math.ceil(total/size)
 slot.hidden=last<=5
 slot.replaceChildren()
 if(slot.hidden)return
 const current=Math.floor(start/size)+1
 slot.innerHTML=`<input type="text" inputmode="numeric" enterkeyhint="go" maxlength="6" autocomplete="off" aria-label="页码" value="${current}"><span>/ ${last}</span><button type="button" title="跳转到指定页" aria-label="跳转到指定页">${icon('arrow',15)}</button>`
 const entry=$('input',slot)
 function jump(){
  if(!/^[0-9]+$/.test(entry.value)){entry.value=current;entry.select();return}
  const n=Math.min(last,Math.max(1,Number(entry.value)))
  entry.value=n
  if(n!==current)go((n-1)*size)
 }
 entry.onfocus=()=>entry.select()
 entry.onkeydown=e=>{
  if(e.key==='Enter'&&!e.isComposing){e.preventDefault();e.stopPropagation();jump()}
 }
 $('button',slot).onclick=jump
}

function range(first,length,total,all,filtered){
 return total?`${first+1}–${first+length} / ${total}${filtered?'（共 '+all+' 项）':''}`:'没有匹配项'
}

// Keep the original index in each action even while searching and paging.
// All state is scoped to the owning window, never to an account or URL.
export function mountList(target,{items,render,bar,search,size=16,label='搜索',state={},after}){
 if(!target)return
 const controls=bar||document.createElement('div')
 const term=state.query||''
 controls.hidden=items.length<=size&&!term
 if(!bar&&!controls.hidden)target.before(controls)
 const {input,prev,next,jump,count}=listBar(controls,label,term)
 const rows=items.map((v,i)=>({v,i}))
 const draw=()=>{
  const word=(state.query||'').trim().toLowerCase()
  const hits=word?rows.filter(({v})=>String(search(v)).toLowerCase().includes(word)):rows
  const start=state.start=Math.min(state.start||0,Math.max(0,Math.floor((hits.length-1)/size)*size))
  const page=hits.slice(start,start+size)
  prev.disabled=!start; next.disabled=start+size>=hits.length
  count.textContent=range(start,page.length,hits.length,rows.length,word)
  pageNumber(jump,start,size,hits.length,offset=>{state.start=offset;draw()})
  if(render)target.innerHTML=page.map(({v,i})=>render(v,i)).join('')
  target.scrollTop=0
  after?.(page)
 }
 input.oninput=e=>{if(e.isComposing)return;state.query=input.value;state.start=0;draw()}
 input.oncompositionend=()=>{state.query=input.value;state.start=0;draw()}
 prev.onclick=()=>{state.start=Math.max(0,state.start-size);draw()}
 next.onclick=()=>{state.start+=size;draw()}
 draw()
 return draw
}

// Each server response owns exactly the rows on screen. Drop old values
// before filtering, and never publish a response after a tab change.
export function mountServerList(target,{bar,state,all,label,size,read,render,alwaysSearch=false}){
 const {input,prev,next,jump,count}=listBar(bar,label,state.query||'')
 bar.hidden=!alwaysSearch&&all<=size&&!state.query
 let pending,timer
 function cancel(){clearTimeout(timer);pending?.abort()}
 function request(first,delay=0){
  cancel()
  const controller=pending=new AbortController(),signal=controller.signal
  const query=(state.query||'').trim()
  jump.hidden=true
  target.replaceChildren()
  target.setAttribute('aria-busy','true')
  prev.disabled=next.disabled=true
  count.textContent='查询中…'
  timer=setTimeout(async()=>{
   try{
    const {start,total,items}=await read(first,query,signal)
    if(signal.aborted)return
    state.start=start
    target.innerHTML=render(items)
    count.textContent=range(start,items.length,total,all,query)
    pageNumber(jump,start,size,total,request)
    prev.disabled=!start
    next.disabled=start+items.length>=total
   }catch(e){
    if(!signal.aborted){bar.hidden=false;count.textContent=e.message}
   }finally{if(!signal.aborted)target.removeAttribute('aria-busy')}
  },delay)
 }
 const search=()=>{state.query=input.value;state.start=0;request(0,200)}
 input.oninput=e=>{if(!e.isComposing)search()}
 input.oncompositionend=search
 prev.onclick=()=>request(Math.max(0,state.start-size))
 next.onclick=()=>request(state.start+size)
 request(state.start||0)
 return cancel
}

// Editors retain their original input elements, checked state and order.
// Hidden rows still participate in validation and in the final submission.
export function pageRows(panel,{size=6,label,search,state={}}){
 if(!panel)return ()=>{}
 const bar=document.createElement('div')
 panel.before(bar)
 const refresh=(focus=null)=>{
  const items=[...panel.children]
  if(focus){state.start=Math.max(0,Math.floor(items.indexOf(focus)/size)*size);state.query=''}
  mountList(panel,{bar,items,search,label,size,state,after:page=>{
   const visible=new Set(page.map(row=>row.v))
   for(const row of items)row.hidden=!visible.has(row)
  }})
 }
 let invalid=false
 panel.addEventListener('invalid',e=>{
  if(invalid)return
  invalid=true;queueMicrotask(()=>{invalid=false})
  const row=[...panel.children].find(row=>row.contains(e.target))
  if(row?.hidden)refresh(row)
 },true)
 refresh()
 return refresh
}
