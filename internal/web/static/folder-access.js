import {mountList} from './pages.js'
import {$,api,esc,tool,action,icon,pathURL,select,check,hint,empty,notice,attempt,loading,badge} from './core.js'

const bits={1:'浏览',2:'读取',4:'新建',8:'修改',16:'删除'}
export const modes=n=>Object.entries(bits).filter(([bit])=>n&Number(bit)).map(x=>x[1]).join('、')||'无'
const label=s=>s==='*'?'所有用户':s.replace(/^user:/,'用户 · ').replace(/^group:/,'组 · ')
const human=u=>u.name+(u.disabled?'（已停用）':u.role==='admin'?'（管理员的个人视图）':'')
const ruleBits=r=>`<div class="access-flags">${r.allow?badge('允许 '+modes(r.allow),'green'):''}${r.deny?badge('拒绝 '+modes(r.deny),'red'):''}</div>`
function rules(list){
 if(!list.length)return empty('没有继承的规则','shield')
 return '<div class="access-rules inherited"></div>'
}
const entryRow=(r,i,direct=true)=>`<article class="access-row" data-entry="${i}">
   <div class="stack-info grow"><strong>${esc(label(r.subject))}</strong>
   <small class="selectable">${direct?(r.selfOnly?'允许仅限本级，拒绝向下生效':'本级和下级'):esc(r.path)}</small>
   ${ruleBits(r)}</div>
   ${direct?`<div class="toolbar">${tool('edit','修改','edit-entry')}${tool('trash','移除','remove-entry')}</div>`:''}</article>`
async function editRule(w,data,list,old){
 const candidates=['*',...data.groups.map(g=>'group:'+g),...data.users.map(u=>'user:'+u.name)]
 const used=new Set(list.map(r=>r.subject))
 const choices=Object.fromEntries(candidates.filter(name=>!used.has(name)).map(v=>[v,label(v)]))
 if(!old&&!Object.keys(choices).length){notice('已为全部对象设置了本级权限');return}
 const subject=old?`<strong>${esc(label(old.subject))}</strong>`:select('授权对象','subject',choices,Object.keys(choices).find(k=>k!=='*'))
 const body=subject+
  `<div class="toolbar wrap">${Object.entries({read:'只读',write:'读写',all:'完全控制',deny:'拒绝全部'}).map(([k,v])=>action(v,'preset','','compact',`data-value="${k}"`)).join('')}</div>
   <div class="access-bits">${Object.entries(bits).map(([bit,name])=>select(name,'bit'+bit,{none:'未设置',yes:'允许',no:'拒绝'},old?.allow&bit?'yes':old?.deny&bit?'no':'none')).join('')}</div>`+
  check('允许仅作用于此目录','selfOnly',old?.selfOnly)+hint('拒绝始终向下生效。用户通过父目录到达这里时，每一级都需要浏览权限。')
 return w.dialog(old?'编辑本级权限':'添加本级权限',body,{
  ok:'应用到草稿',ready:form=>{
   form.onclick=e=>{
    const preset=e.target.closest('[data-act=preset]')?.dataset.value
    if(!preset)return
    const allow={read:3,write:15,all:31,deny:0}[preset]
    for(const bit in bits)form.elements['bit'+bit].value=preset==='deny'?'no':allow&bit?'yes':'none'
   }
  },submit:x=>{
   const r={subject:old?.subject||x.subject,allow:0,deny:0}
   for(const bit in bits){
    if(x['bit'+bit]==='yes')r.allow|=Number(bit)
    if(x['bit'+bit]==='no')r.deny|=Number(bit)
   }
   if(!r.allow&&!r.deny)throw Error('请选择至少一项允许或拒绝')
   if(x.selfOnly&&r.allow)r.selfOnly=true
   return r
  }
 })
}
function decision(d){
 const u=d.users.find(v=>v.name===d.user),v=d.decision
 const base=v.scope==='home'?'个人目录':v.scope==='owner'?'目录所有者':'目录规则'
 return `<div class="card stack">
  <div class="line wrap">${icon('user',18)}<b>${esc(u.name)}</b>${badge(base)}
   ${u.groups?.length?`<small>用户组 · ${esc(u.groups.join('、'))}</small>`:''}</div>
  <div class="access-effective">${Object.entries(bits).map(([bit,label])=>`<span class="${v.effective&bit?'granted':v.denied&bit?'forbid':''}">${icon(v.effective&bit?'check':v.denied&bit?'close':'minus',15)}${label}</span>`).join('')}</div>
  ${v.disabled?hint('该账号已停用。','warning'):v.missingBrowse?hint('先补齐 '+v.missingBrowse+' 的浏览权限，才能访问此目录。','warning'):''}
  <small>可执行 · ${modes(v.effective)}</small>
  <small>允许 · ${modes(v.granted)}　拒绝 · ${modes(v.denied)}</small>
  ${v.pinned?hint('此目录或下级有关联设置，移除关联前不可移动或删除。'):''}
 </div>${v.matches.length?' <strong>匹配的规则</strong>'+rules(v.matches):''}`
}

export async function folderAccess(w,item){
 const data=await api('folder-access?path='+pathURL(item.path))
 if(w.closed)return
 if(item.etag!==data.etag){notice('目录已变化，请刷新后再设置权限',true);return}
 const searchState={}
 const direct=data.rules.map(({path,...r})=>r)
 const policy={...data.policy}
 let tab='rules',user=data.user,generation=0,dirty=false
 const users=Object.fromEntries(data.users.map(u=>[u.name,human(u)]))
 const draft=action=>({action,path:data.path,revision:data.revision,etag:data.etag,user,policy:{...policy},rules:direct.map(r=>({...r}))})
 const sections={rules:'本级权限',inherit:'归属和继承',preview:'有效权限'}
 const body=`<div class="access-header"><b class="selectable">${esc(data.path)}</b><small class="draft-state">已保存</small></div>
   <div class="tabs">${Object.entries(sections).map(([k,v])=>`<button type="button" data-access="${k}">${v}</button>`).join('')}</div>
   <div class="access-content stack"></div>`
 const ready=form=>{
  const panel=$('.access-content',form),save=$('button[type=submit]',form)
  const mark=()=>{
   dirty=true;save.disabled=false
   $('.draft-state',form).textContent='尚未保存'
  }
  save.disabled=true
  async function review(){
   const ticket=++generation
   const target=$('.access-result',panel)
   target.innerHTML=loading()
   try{
    const d=await api('folder-access',draft('preview'))
    if(ticket!==generation||!target.isConnected)return
    target.innerHTML=tab==='preview'?decision(d):
      `<small>当前归属 · ${esc(d.folder.owner||'系统管理')}${d.folder.ownerPath?'　来源 · '+esc(d.folder.ownerPath):''}</small>
       <strong>生效的上级规则</strong>${rules(d.inherited)}`
    const items=tab==='preview'?d.decision.matches:d.inherited
    if(items?.length)mountList($('.access-rules.inherited',target),{items,search:r=>label(r.subject)+' '+r.path,size:8,label:'搜索路径或授权对象',render:(r,i)=>entryRow(r,i,false)})
   }catch(e){if(ticket===generation&&target.isConnected)target.innerHTML=hint(e.message,'warning')}
  }
  function draw(){
   generation++
   for(const b of form.querySelectorAll('[data-access]'))b.classList.toggle('active',b.dataset.access===tab)
   if(tab==='rules'){
    panel.innerHTML=`<div class="space-between wrap"><div class="stack-info"><strong>本级规则 · ${direct.length}</strong>
      <small>允许项叠加，拒绝优先。用户组的权限对全组成员生效。</small></div>
      ${action('添加规则','add-entry','plus','primary compact')}</div><div class="access-rules"></div>`
    const target=$('.access-rules',panel)
    if(!direct.length)target.innerHTML=empty('未单独授权','shield')
    else mountList(target,{items:direct,search:r=>label(r.subject),size:8,label:'搜索授权对象',state:searchState,render:entryRow})
    return
   }
   if(tab==='inherit'){
    panel.innerHTML=(data.folder.private?hint(data.folder.home?'此目录归属个人目录，所有者和配额由系统管理。':'此路径位于受保护的同名目录，不能指定其他所有者。'):
     select('目录所有者','owner',{'':'沿用上级或系统管理',...users},policy.owner||'')+
     hint('指定所有者将授予此目录及下级完整权限，仍受拒绝规则和父目录浏览权限限制。不会改变磁盘配额或 Linux 用户。'))+
     check('停止继承上级允许和上级指定的所有者','isolated',policy.isolated)+
     hint('上级拒绝和个人目录默认权限继续生效。独立共享协议另行授权。')+
     '<div class="access-result stack"></div>'
   }else{
    panel.innerHTML=select('按用户的个人视图预览','user',users,user)+
     '<div class="access-result stack" aria-live="polite"></div>'
   }
   review()
  }
  form.onchange=e=>{
   const f=e.target
   if(f.name==='user')user=f.value
   else if(f.name==='owner'){policy.owner=f.value;mark()}
   else if(f.name==='isolated'){policy.isolated=f.checked;mark()}
   else return
   review()
  }
  form.onclick=e=>attempt(async()=>{
   const button=e.target.closest('button')
   if(!button||save.disabled&&dirty)return
   if(button.dataset.access){tab=button.dataset.access;draw();return}
   const act=button.dataset.act,i=Number(button.closest('[data-entry]')?.dataset.entry)
   if(act==='remove-entry'){direct.splice(i,1);mark();draw();return}
   if(act!=='add-entry'&&act!=='edit-entry')return
   const entry=await editRule(w,data,direct,act==='edit-entry'?direct[i]:null)
   if(entry&&form.isConnected){
    if(act==='edit-entry')direct[i]=entry
    else {direct.push(entry);searchState.query='';searchState.start=Math.floor((direct.length-1)/8)*8}
    mark();draw()
   }
  })
  draw()
 }
 const done=await w.dialog('目录权限',body,{wide:true,className:'folder-access',ready,ok:'保存权限',submit:()=>{
  if(!dirty)throw Error('尚未修改权限')
  return api('folder-access',draft('save'))
 }})
 if(done)notice('目录权限已更新')
 return !!done
}
