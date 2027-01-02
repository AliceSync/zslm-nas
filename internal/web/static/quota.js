import {mountList} from './pages.js'
import {$,api,action,bytes,esc,humanPath,pathURL,badge,empty} from './core.js'

// Render limits before measuring large directories. A view owns at most one
// measurement at a time, and leaving it cancels the outstanding scan.
export const quotaCards=()=>'<div class="stack" data-quota></div>'
export function showQuotas(root,info,user,signal,edit=false,state={}){
 const target=$('[data-quota]',root)
 if(!info.homes?.length){
  target.innerHTML=empty('尚无个人目录','disk','存储池挂载并建立个人目录后，可在这里查看限额。')
  return
 }
 let pending,timer,initial=true
 const stop=()=>{clearTimeout(timer);pending?.abort()}
 signal.addEventListener('abort',stop,{once:true})
 mountList(target,{items:info.homes,size:8,label:'搜索存储池或目录',state,
  search:h=>h+' '+humanPath('/'+h.split('/')[1]),
  after(){
   stop()
   if(signal.aborted)return
   pending=new AbortController()
   if(initial)measureQuotas(target,user,pending.signal)
   else timer=setTimeout(()=>measureQuotas(target,user,pending.signal),260)
   initial=false
  },
  render:home=>{
  const pool=home.split('/')[1],limit=info.limits[pool]
  return `<article class="card stack quota-row" data-home="${esc(home)}">
   <div class="space-between wrap"><div class="stack-info"><strong>${esc(humanPath('/'+pool))} ${info.home===home?badge('首选'):''}</strong>
    <small class="selectable">${esc(home)}</small></div>
    <div class="toolbar"><b>${limit?'上限 '+bytes(limit):'不限额'}</b>
    ${edit?action('设置限额','editQuota','edit','compact'):''}</div></div>
   <div class="quota-measure" role="status"><small>等待读取用量…</small></div>
  </article>`
 }})
}
async function measureQuotas(root,user,signal){
 for(const row of root.querySelectorAll('.quota-row')){
  if(!row.isConnected||signal.aborted)return
  const home=row.dataset.home,out=$('.quota-measure',row)
  out.innerHTML='<small>正在统计…</small>'
  try{
   const q=await api('quota?user='+pathURL(user)+'&pool='+pathURL(home.split('/')[1]),undefined,{signal})
   if(!row.isConnected||signal.aborted)return
   if(q.home!==home)throw Error('目录已变更，请刷新')
   const occupied=q.used+q.reserved
   out.innerHTML=`<div class="space-between wrap"><span>已用 ${bytes(q.used)} · 预留 ${bytes(q.reserved)}</span>
    ${q.quota?occupied>q.quota?badge('超出 '+bytes(occupied-q.quota),'red'):'额度剩余 '+bytes(q.quota-occupied):''}</div>
    ${q.quota?`<progress aria-label="额度使用" max="${q.quota}" value="${Math.min(occupied,q.quota)}"></progress>`:''}`
  }catch(e){
   if(signal.aborted)return
   out.innerHTML=`<small>${esc(e.status===404||e.status===403?'存储池离线或目录不可用':e.message||'读取失败，请刷新重试')}</small>`
  }
 }
}
