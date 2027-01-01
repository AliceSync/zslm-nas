import {hostInfo,hostAction,esc,field,action,bytes,hint,pill,loading,notice,prompts,state} from './core.js'

export function memoryPane(w,refresh){
 const {dialog}=prompts(w)
 let current,problem='',seq=0,busy=false
 const row=(title,v)=>`<div class="net-row"><span>${esc(title)}</span><strong>${esc(v)}</strong></div>`
 const load=async()=>{
  if(busy||state.me.remote)return
  const n=++seq
  try{const d=await hostInfo('swap');if(n===seq){current=d;problem=''}}
  catch(e){if(n===seq)problem=e.message}
  finally{if(n===seq)refresh()}
 }
 const html=()=>{
  if(state.me.remote)return hint('请在本机管理入口配置虚拟内存。')
  if(problem)return hint(problem,'warning')
  if(!current)return loading()
  const {swap:s,systemSpace:d}=current,size=s.sizeMiB*1048576
  const buttons=size? (s.active?action('停用','disable','stop','compact'):action('启用','enable','play','compact primary')+action('移除','remove','trash','compact danger')):action('创建交换文件','create','plus','compact primary',d.available<268435456?'disabled':'')
  return `<section class="card stack">
   <div class="space-between wrap"><div class="line"><h3>系统交换文件</h3>${pill(s.active?'使用中':size?'已停用':'未创建',s.active?'green':'gray')}</div><div class="toolbar">${buttons}</div></div>
   ${row('物理内存可用 / 总计',bytes(s.memoryAvailable)+' / '+bytes(s.memoryTotal))}
   ${row('系统盘可分配',bytes(d.available))}
   ${size?row('交换文件已用 / 容量',bytes(s.used)+' / '+bytes(size))+row('开机启用',s.automatic?'是':'否'):''}
   ${s.external?row('其他交换区 · 仅显示',bytes(s.external)):''}
   ${s.automatic&&!s.active?hint('上次启用未完成。请重试或停用开机启用。','warning')+action('停用开机启用','disable','stop','compact'):''}
  </section>`+hint('交换文件可缓解内存不足，频繁交换会增加磁盘写入。仅使用系统 ext4 分区，按 256 MiB 分配，为系统维护保留 4 GiB。启用后开机自动恢复。')
 }
 const act=async a=>{
  if(!current||busy||!['create','enable','disable','remove'].includes(a))return
  const s=current.swap,limit=Math.min(65536,Math.floor(current.systemSpace.available/268435456)*256)
  const title={create:'创建交换文件',enable:'启用交换文件',disable:'停用虚拟内存',remove:'移除交换文件'}[a]
  const text={create:'创建后可单独启用。',enable:'立即使用，并在下次启动时恢复。',disable:'将已换出的页面移回内存。可用内存不足时会拒绝执行。',remove:'仅删除由作死Nas 创建并已停用的交换文件。'}[a]
  busy=true;seq++
  try{
   const result=await dialog(title,(a==='create'?field('分配容量（MiB）','size',String(Math.min(2048,limit)),'number',`required min="256" step="256" max="${limit}"`):'')+hint(text),{ok:title,danger:a==='remove',submit:x=>hostAction({op:'swap',action:a,token:s.token,sizeMiB:a==='create'?Number(x.size):0})})
   if(result){current=result;refresh();notice(title+'完成')}
  }finally{busy=false}
 }
 return {load,act,html}
}
