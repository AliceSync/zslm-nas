import {$,$$,api,admin,demo,state,icon,esc,fmt,date,bytes,humanPath,action,tool,field,hint,badge,pill,notice,pre,check,select,roleLabels,roleName,strongField,openApp,copyText,localDownload,pathURL,defaultDir,empty,attempt,expire,signOut} from './core.js'
import {mountList,mountServerList} from './pages.js'
import {quotaCards,showQuotas} from './quota.js'
import {bindPaths,pathField,modes} from './files.js'
import {sharePane} from './shares.js'
import {sync} from './overview.js'
import {changeAvatar,notificationSettings,pushAction,sendCode} from './profile.js'
import {shortcutEditor} from './shortcuts.js'
import {themeEditor} from './theme.js'
import {avatar} from './icons.js'

const tabs=(labels,key)=>`<div class="tabs">${Object.entries(labels).map(([k,t])=>`<button class="${k===key?'active':''}" data-act="tab" data-tab="${k}">${t}</button>`).join('')}</div>`
const title=(t,txt,more='')=>`<div class="section-title"><div><h2>${esc(t)}</h2><small>${esc(txt)}</small></div><div class="toolbar">${more}</div></div>`
const nameField=label=>field(label,'name','','text','required pattern="[a-z][a-z0-9_\\-]{0,30}" placeholder="小写字母开头，最长 31 位"')
const authQR=(path,side=53)=>path?`<svg class="otp-qr" viewBox="0 0 ${side} ${side}" role="img" aria-label="身份验证器绑定二维码"><rect width="100%" height="100%" fill="white"/><path fill="black" d="${esc(path)}"/></svg>`:''
const permissions=['浏览','读取','新建','修改','删除']
const subjectLabel=s=>s==='*'?'所有用户的个人视图':s.replace(/^group:/,'组 · ').replace(/^user:/,'用户 · ')

const quotaFields=(value,label="个人目录容量上限")=>{
 const units={'1048576':'MiB','1073741824':'GiB','1099511627776':'TiB'}
 const unit=!value?1073741824:value%1099511627776===0?1099511627776:value%1073741824===0?1073741824:1048576
 return `<div class="form-grid">${field(label,'capacity',String(value/unit),'number','min="0" required step="any"')}${select('单位','unit',units,String(unit))}</div>`+hint('填 0 表示不限额。按文件逻辑大小计入原目录，包含回收站和其他用户写入的文件。')
}
const readQuota=x=>{
 const n=Math.round(Number(x.capacity)*Number(x.unit))
 if(!Number.isSafeInteger(n)||n<0||n===0&&Number(x.capacity)>0)throw Error('容量须在 0 到 8 PiB 之间')
 return n
}

export async function policy(w,params={}){
 const {dialog,view}=w
 let quotaUser,measure,stopPage,quotaDetail
 const activeRules=new Map(),activeHomes=new Map()
 const filters=new Map()
 w.clean.push(()=>{measure?.abort();stopPage?.()})
 let tab=params.path?'rules':params.tab||'users',data
 const load=async()=>{data=await api('policy?view=compact');draw()}
 const details=async(name,signal)=>{
  const d=await api('quota?view=pools&user='+pathURL(name),undefined,{signal})
  if(data.revision!==d.revision)throw Error('目录或配额已更新，请刷新用户管理')
  return {...d,name}
 }
 const save=async (op,values)=>{
  data=await api('policy?view=compact',{action:op,revision:data.revision,...values})
  return true
 }
 function draw(){
  measure?.abort()
  stopPage?.();activeRules.clear();activeHomes.clear();quotaDetail=null
  const {users,groups,ruleCount}=data
  const focused=tab==='homes'&&users.find(u=>u.name===quotaUser)
  const labels={users:'用户',homes:'个人目录',groups:'用户组',rules:'路径权限',evaluate:'权限查询'}
  if(!Object.hasOwn(labels,tab))tab='users'
  let body='',list
  const page=(items,label,search,render,size=16)=>{
   list={items,render,label,search,size}
   return ''
  }
  if(tab==='users'){
   body=title('本机账户',users.length+(state.me.managed?' 个账户 · 仅管理员可激活个人 SSH 账户':' 个账户 · 仅用于网页与文件共享'),action('新建用户','addUser','plus','primary'))+
    `<div data-list-bar></div><div class="table-wrap adapt"><table><thead><tr><th>用户名</th><th>角色</th><th>所属组</th><th>安全状态</th><th></th></tr></thead><tbody data-list>
    ${page(users,'搜索用户或组',u=>[u.name,...u.groups||[]].join(' '),(u,i)=>`<tr data-i="${i}"><td><div class="line">${avatar(28,u.name===state.me.user)}<b>${esc(u.name)}</b>${u.name===state.me.user?badge('自己'):''}</div></td>
     <td data-label="角色">${roleName(u.role)}</td><td data-label="所属组"><div class="chips">${(u.groups||[]).slice(0,4).map(g=>badge(g,'gray')).join('')+(u.groups?.length>4?'<small>共 '+u.groups.length+' 组</small>':'')||'—'}</div></td>
     <td data-label="安全状态"><div class="chips">${u.disabled?pill('已停用','red'):pill('正常')}${u.mfa?badge('2FA'):''}${u.sftp?badge('SFTP'):''}</div></td>
     <td class="actions"><div class="toolbar">${u.name===state.me.user?action('个人设置','self','settings','compact'):tool('edit','角色、组与停用','updateUser')+tool('key','重置密码','resetPassword')+(u.mfa?tool('shield','重置双因素验证','clearMFA'):'')+(u.sftp?tool('lock','撤销全部共享设备','revokeDevices'):'')}</div></td></tr>`)}
    </tbody></table></div>`+
    hint('“我的文件”从个人目录打开。管理员通过“文件管理”访问全部存储。'+(state.me.managed?' 新管理员首次登录后可用同名 SSH 账户和 sudo。系统与服务保留名称不可用。':''))
  }else if(focused){
   body=title(focused.name+' · 容量限制','选择一个存储池调整限额，其他存储池不受影响。',action('返回个人目录','closeQuota','left','compact'))+quotaCards()
  }else if(tab==='homes'){
   body=title('个人目录与配额',data.homePool?'首选池 · '+humanPath('/'+data.homePool):'尚未创建存储池',data.homePool?action('更改首选池','homePool','disk','compact'):'')+
   hint('每个池为账号建立 user/登录 ID，配额按池独立计算。导入的同名目录须由管理员先整理。')+
   `<div data-list-bar></div><div class="table-wrap adapt"><table><thead><tr><th>用户</th><th>目录</th><th>容量上限</th><th></th></tr></thead><tbody data-list></tbody></table></div>`
  }else if(tab==='groups'){
   const roster=new Map(groups.map(g=>[g,[]]))
   for(const u of users)for(const group of u.groups||[])roster.get(group)?.push(u)
   body=title('用户组','编辑用户时可以将其加入多个组。',action('新建组','addGroup','plus','primary'))+
    (groups.length?`<div data-list-bar></div><div class="grid2" data-list>${page(groups,'搜索组或成员',g=>[g,...roster.get(g).map(u=>u.name)].join(' '),(g,i)=>{
     const members=roster.get(g)
     return `<div class="card stack" data-i="${i}"><div class="line"><span class="mini-icon">${icon('users')}</span><h3 class="grow">${esc(g)}</h3>${tool('trash','删除空组','removeGroup')}</div>
     <div class="chips">${members.slice(0,8).map(u=>badge(u.name,'gray')).join('')+(members.length>8?'<small>共 '+members.length+' 人</small>':'')||'<small>尚无成员</small>'}</div><div class="space-between"><small>${data.groupRules['group:'+g]||0} 条路径规则</small><div class="toolbar">${members.length>8?action('查看成员','groupMembers','users','compact'):''}${action('授权','groupRule','shield','compact')}</div></div></div>`
    })}</div>`:empty('暂无用户组','users'))
  }else if(tab==='rules'){
   body=title('文件与目录权限','默认向下继承。仅当前路径的允许项不会自动授予下级。',action('新建规则','rule','plus','primary'))+
   hint('允许项按用户和组叠加，显式拒绝优先。授权子目录时，需要为每一级父目录授予浏览权限。池级允许不进入同名个人目录，拒绝始终向下生效。')+
   (ruleCount?`<div data-list-bar></div><div class="table-wrap adapt"><table><thead><tr><th>路径与主体</th><th>允许</th><th>拒绝</th><th></th></tr></thead>
    <tbody data-list></tbody></table></div>`:empty('没有路径权限规则','shield'))
  }else{
   body=title('查询有效权限','计算用户组、继承规则、拒绝项和角色限制共同生效的结果。')+
    `<form class="card stack access-check">${select('用户','user',Object.fromEntries(users.flatMap(v=>v.role==='admin'?[[v.name,v.name+' · 文件管理'],['personal:'+v.name,v.name+' · 我的文件']]:[[v.name,v.name+' · '+roleName(v.role)]])),users.find(u=>u.role!=='admin')?.name)}
    ${pathField('目标路径','path',defaultDir(),'any')}<div class="line"><button class="btn primary">查询权限</button></div>
    <div class="permission-result"></div></form>`
  }
  w.html(`<div class="page">${tabs(labels,tab)}${body}</div>`)
  const readPage=view=>(start,q,signal)=>{
   const params=new URLSearchParams({view,revision:data.revision,start,q})
   if(q)for(const [id,name] of Object.entries(state.overview?.poolNames||{})){
    if(name.toLowerCase().includes(q.toLowerCase()))params.append('pool',id)
   }
   return api('policy?'+params,undefined,{signal})
  }
  if(tab==='homes'&&!focused){
   if(!filters.has(tab))filters.set(tab,{})
   stopPage=mountServerList($('[data-list]',w.body),{bar:$('[data-list-bar]',w.body),state:filters.get(tab),all:users.length,alwaysSearch:true,label:'搜索用户、存储池或路径',size:16,read:readPage('homes'),render:items=>{
    activeHomes.clear()
    return items.map(({name,index,count,matches,preview})=>{
     if(users[index]?.name!==name)throw Error('账户列表已更新，请刷新')
     activeHomes.set(index,preview[0]?.path)
     const more=matches<count?'匹配 '+matches+' / '+count+' 个目录':count>2?'共 '+count+' 个目录':''
     return `<tr data-i="${index}"><td>${esc(name)}</td>
      <td data-label="目录" class="selectable mono">${preview.map(h=>esc(h.path)).join('<br>')||'尚无个人目录'}${more?'<br><small>'+more+'</small>':''}</td>
      <td data-label="容量上限">${preview.map(h=>h.limit?bytes(h.limit):'不限额').join('<br>')||'—'}</td>
      <td class="actions"><div class="toolbar">${action('用量与配额','quota','disk','compact')}${tool('shield','目录权限','homeRule')}${tool('folder','打开目录','openHome')}</div></td></tr>`
    }).join('')
   }})
  }
  if(tab==='rules'&&ruleCount){
   if(!filters.has(tab))filters.set(tab,{})
   const row=(r,i)=>`<tr data-i="${i}"><td><div class="stack-info" title="${esc(r.path)}"><strong>${esc(r.path)}</strong><small>${esc(subjectLabel(r.subject))}</small></div></td>
     <td data-label="允许">${r.allow?badge(modes(r.allow),'green')+(r.selfOnly?' <small>仅当前路径</small>':''):'—'}</td><td data-label="拒绝">${r.deny?badge(modes(r.deny),'red'):'—'}</td>
     <td class="actions"><div class="toolbar">${tool('edit','编辑规则','editRule')}${tool('trash','移除规则','removeRule')}</div></td></tr>`
   stopPage=mountServerList($('[data-list]',w.body),{bar:$('[data-list-bar]',w.body),state:filters.get(tab),all:ruleCount,label:'搜索路径或授权对象',size:16,
    read:readPage('rules'),
    render:items=>{
     activeRules.clear()
     return items.map(({index,rule})=>{activeRules.set(index,rule);return row(rule,index)}).join('')
    }})
  }
  if(list){
   if(!filters.has(tab))filters.set(tab,{})
   mountList($('[data-list]',w.body),{...list,bar:$('[data-list-bar]',w.body),state:filters.get(tab)})
  }
  if(focused){
   measure=new AbortController()
   if(!filters.has('user:'+focused.name))filters.set('user:'+focused.name,{})
   const signal=measure.signal
   const pane=$('[data-quota]',w.body)
   pane.textContent='正在读取个人目录…'
   details(focused.name,signal).then(info=>{
    if(signal.aborted||w.closed)return
    quotaDetail=info
    showQuotas(w.body,info,focused.name,signal,true,filters.get('user:'+focused.name))
   }).catch(e=>{if(!signal.aborted)pane.textContent=e.message})
  }
  const form=$('.access-check',w.body)
  if(form){
   bindPaths(form)
   form.oninput=form.onchange=e=>{if(e.target.name)$('.permission-result',form).replaceChildren()}
   form.onsubmit=e=>{
    e.preventDefault()
    attempt(async()=>{
     const result=await api('access?'+new URLSearchParams(new FormData(form)))
     if(result.user!==form.elements.user.value||result.path!==form.elements.path.value)return
     const info=[]
     if(result.disabled)info.push(hint('账户已停用。','warning'))
     else if(result.role==='admin'&&!result.user.startsWith('personal:'))info.push(hint('文件管理视图可管理所有目录。目录保护与磁盘边界仍然生效。'))
     else if(result.scope==='owner')info.push(hint('目录所有者默认拥有全部文件权限。用户和组的拒绝规则仍然生效。'))
     else if(result.scope==='home')info.push(hint('同名个人目录默认授予所有文件权限。用户和组的拒绝规则仍然生效。'))
     if(!result.disabled&&result.user.startsWith('personal:'))info.push(hint('当前查询“我的文件”，仅使用个人目录与路径授权。'))
     if(result.missingBrowse)info.push(hint('路径中首先缺少浏览权限的位置为 '+result.missingBrowse+'。','warning'))
     if(result.denied)info.push(hint('显式拒绝优先，已拒绝 '+modes(result.denied)+'。','warning'))
     if(result.pinned)info.push(hint('此路径或其下级有权限关联，不能直接移动或删除。'))
     const row=r=>`<tr><td class="selectable">${esc(r.path)}</td><td>${esc(subjectLabel(r.subject))}</td><td>${modes(r.allow)}</td><td>${modes(r.deny)}</td></tr>`
     $('.permission-result',form).innerHTML=`<div class="stack compact">
      <div class="chips">${permissions.map((p,i)=>badge(p,(result.effective&(1<<i))?'green':(result.denied&(1<<i))?'red':'gray')).join('')}</div>
      <p>有效权限 · ${modes(result.effective)}</p>${info.join('')}
      ${result.matches.length?`<b>命中的路径规则</b><div data-result-bar></div><div class="table-wrap"><table><thead><tr><th>路径</th><th>授权对象</th><th>允许</th><th>拒绝</th></tr></thead><tbody data-result></tbody></table></div>`:''}
      <small>仅预览 NAS 目录权限，不检查路径是否存在。移动文件还需读取、删除权限及目标目录的新建权限。</small>
     </div>`
     if(result.matches.length)mountList($('[data-result]',form),{items:result.matches,render:row,bar:$('[data-result-bar]',form),label:'搜索命中路径或对象',search:r=>r.path+' '+subjectLabel(r.subject),size:8})
    })
   }
  }
 }
 const editUser=u=>{
  const selected=new Set(u?.groups||[])
  return dialog(u?'编辑 · '+u.name:'新建用户',
   (u?'':nameField('用户名')+strongField()+quotaFields(0,'每个存储池的初始限额'))+select('角色','role',roleLabels,u?.role||'member')+
   (data.groups.length?`<div class="stack compact"><span class="label selected-groups">所属组</span><div class="checklist member-groups"></div></div>`:'')+
   (u?check('停用此用户','disabled',u.disabled)+hint('保存会撤销此用户的登录会话与 SFTP 授权。','warning'):''),
   {ok:'保存',ready:form=>{
    const target=$('.member-groups',form)
    if(!target)return
    const count=()=>$('.selected-groups',form).textContent=`所属组 · 已选 ${selected.size} / ${data.groups.length}`
    mountList(target,{items:data.groups,size:12,search:g=>g,label:'搜索用户组',render:g=>check(g,'groups',selected.has(g),g)})
    target.onchange=e=>{const {checked,value}=e.target;if(checked)selected.add(value);else selected.delete(value);count()}
    count()
   },submit:x=>save(u?'updateUser':'addUser',{name:u?.name||x.name,newPassword:x.newPassword,role:x.role,quota:u?undefined:readQuota(x),groups:data.groups.filter(g=>selected.has(g)),disabled:!!x.disabled})})
 }

 async function rule(path=defaultDir(),subject='',old=null){
  const subjects={}
  for(const u of data.users)subjects['user:'+u.name]=(u.role==='admin'?'管理员个人视图 · ':'用户 · ')+u.name
  for(const g of data.groups)subjects['group:'+g]='组 · '+g
  subjects['*']='所有用户的个人视图'
  const settings=permissions.map((p,i)=>select(p,'bit'+i,{'0':'继承','1':'允许','2':'拒绝'},String(old?.allow&(1<<i)?1:old?.deny&(1<<i)?2:0))).join('')
  const ok=await dialog(old?'修改路径规则':'新建路径规则',
   (old?`<div class="codebox">${esc(old.path)} · ${esc(subjectLabel(old.subject))}</div>`:
    pathField('文件或目录','path',path,'any')+select('授权对象','subject',subjects,subject))+
   `<div class="permission-grid">${settings}</div>`+
   check('允许项仅对当前路径生效','selfOnly',old?.selfOnly)+
   hint('父目录只勾选浏览并限制在当前路径，即可隐藏未单独授权的同级项目。拒绝始终向下继承。同一对象与路径只保留一条规则。'),
   {ok:'保存规则',wide:true,ready:bindPaths,submit:x=>{
    const rule={path:old?.path||x.path,subject:old?.subject||x.subject,allow:0,deny:0}
    permissions.forEach((_,i)=>{const a=x['bit'+i];if(a==='1')rule.allow|=1<<i;if(a==='2')rule.deny|=1<<i})
    rule.selfOnly=!!rule.allow&&x.selfOnly==='yes'
    return save('rule',{rule})
   }})
  if(ok){tab='rules';draw();notice('权限规则已更新')}
 }
 w.act=async(act,b)=>{
  if(act==='tab'){quotaUser='';tab=b.dataset.tab;draw();return}
  if(act==='homePool'){
   const pools=(await api('files?view=admin&path=/')).items
   const choices=Object.fromEntries(pools.map(v=>[v.name,humanPath(v.path)+' · '+bytes(v.free)+' 可用']))
   const ok=await dialog('更改默认存储池',select('个人目录位置','name',choices,data.homePool)+hint('首选池仅决定默认写入位置。其他存储池的文件、配额和访问权限保持不变。','warning'),{
    ok:'切换',submit:x=>save('homePool',{name:x.name})})
   if(ok){
    await sync(true)
    state.me.home=data.users.find(u=>u.name===state.me.user)?.home
    draw()
    notice('已更新默认池')
   }
   return
  }
  const i=Number(b.closest('[data-i]')?.dataset.i)
  const u=data.users[i],g=data.groups[i],r=activeRules.get(i)
  if(act==='groupMembers'){
   const items=data.users.filter(v=>v.groups?.includes(g))
   return w.view(g+' · '+items.length+' 名成员','<div class="stack group-members"></div>',{ready:form=>{
    mountList($('.group-members',form),{items,size:10,label:'搜索成员',search:u=>u.name,
     render:u=>`<div class="line"><b class="grow">${esc(u.name)}</b>${esc(roleName(u.role))} ${u.disabled?pill('停用','red'):pill('正常')}</div>`})
   }})
  }
  if(act==='homeRule'||act==='openHome'){
   if(!u.home)return notice('请先创建存储池或整理同名目录',true)
   const preferred=filters.get('homes')?.query?activeHomes.get(i):u.home
   measure?.abort();measure=new AbortController()
   const {signal}=measure
   const {homes}=await details(u.name,signal)
   if(signal.aborted||w.closed)return
   const home=homes.length>1?(await dialog('选择个人目录',select('存储位置','path',Object.fromEntries(homes.map(p=>[p,humanPath('/'+p.split('/')[1])+' · '+p])),preferred),{ok:'继续',submit:x=>x.path})):u.home
   if(home)return act==='homeRule'?rule(home):openApp('adminfiles',{path:home})
   return
  }
  if(act==='quota'||act==='closeQuota'){
   quotaUser=act==='quota'?u.name:''
   draw();return
  }
  if(act==='editQuota'){
   const focused=quotaDetail
   const home=b.closest('[data-home]').dataset.home,pool=home.split('/')[1]
   if(!focused?.homes.includes(home))return
   const result=await dialog('设置限额 · '+focused.name,
    `<div class="stack-info"><b>${esc(humanPath('/'+pool))}</b><small class="selectable">${esc(home)}</small></div>`+
    quotaFields(focused.limits[pool])+hint('仅修改此池。新限额低于已用空间时会停止新增写入，保留现有文件。'),{
    ok:'保存配额',submit:x=>save('quota',{name:focused.name,pool,quota:readQuota(x)})})
   if(result){draw();await sync(true);notice('分池限额已更新')}
   return
  }
  let ok
  switch(act){
   case 'self':return openApp('settings',{tab:'account'})
   case 'addUser':ok=await editUser();break
   case 'updateUser':ok=await editUser(u);break
   case 'revokeDevices':ok=await dialog('撤销设备访问',hint('将撤销 '+u.name+' 的所有 SFTP 设备公钥。网页登录保留。','warning'),{danger:true,ok:'撤销授权',submit:x=>save(act,{name:u.name,...x})});break
   case 'resetPassword':case 'clearMFA':
    ok=await dialog(act==='clearMFA'?'重置双因素验证':'重置登录密码',
     hint('将为 '+u.name+' 重置凭据，并撤销该账户的全部登录会话和 SFTP 授权。','warning')+(act==='resetPassword'?strongField('新密码'):''),
     {ok:'确认重置',danger:true,submit:x=>save(act,{name:u.name,...x})});break
   case 'addGroup':ok=await dialog('创建用户组',nameField('组名'),{ok:'创建',submit:x=>save(act,x)});break
   case 'removeGroup':ok=await dialog('删除用户组',hint('删除 '+g+' 前，请先移除成员和关联的权限规则。','warning'),{danger:true,ok:'删除',submit:x=>save(act,{name:g,...x})});break
   case 'removeRule':ok=await dialog('移除路径规则',hint('移除 '+r.subject+' 对 '+r.path+' 的规则后，将重新计算继承权限。','warning'),{danger:true,ok:'移除',submit:x=>save(act,{rule:r,...x})});break
   case 'groupRule':return rule(defaultDir(),'group:'+g)
   case 'rule':return rule()
   case 'editRule':return rule(r.path,r.subject,r)
  }
  if(ok){draw();notice('已保存')}
 }
 w.refresh=load
 w.navigate=async p=>{tab=p.tab||'rules';await load();if(p.path)await rule(p.path)}
 await load()
 if(params.path)await rule(params.path)
}

const setting=(ico,t,copy,button)=>`<div class="setting"><span class="mini-icon">${icon(ico,18)}</span><div class="grow"><strong>${esc(t)}</strong><p>${esc(copy)}</p></div><div class="toolbar">${button}</div></div>`

async function secret(view,title,text,description,filename=''){
 return view(title,hint(description,'warning')+`<div class="codebox mono">${esc(text)}</div><div class="toolbar">${action('复制','copy','copy')}${filename?action('保存到本机','save','download'):''}</div>`,{
  ready:form=>{
   $('[data-act=copy]',form).onclick=()=>attempt(()=>copyText(text))
   if(filename)$('[data-act=save]',form).onclick=()=>localDownload(filename,text,'text/plain')
  }
 })
}

export async function settings(w,params={}){
 const {dialog,view}=w
 let tab=params.tab||'account',place=params.place,delivery=await api('notifications'),stopEditor
 w.clean.push(()=>stopEditor?.())
 const sections={account:['user','账户安全'],notifications:['bell','邮箱与推送'],desktop:['grid','桌面外观'],shortcuts:['pin','快捷方式']}
 const devices=sharePane(w,()=>{if(tab==='sftp')draw()},true)
 if(!admin()&&state.me.managed&&!state.me.remote)sections.sftp=['key','SFTP 设备']
 if(!Object.hasOwn(sections,tab))tab='account'
 function draw(){
  stopEditor?.();stopEditor=null
  const me=state.me
  const nav=Object.entries(sections).map(([k,[i,l]])=>`<button class="${tab===k?'active':''}" data-act="nav" data-tab="${k}">${icon(i,17)}${l}</button>`).join('')
  let html=''
  switch(tab){
   case 'account':
    html=`<div class="card"><div class="line">${avatar(54)}<div class="grow"><h2>${esc(me.user)}</h2><p>${roleName(me.role)} · ${esc(state.overview?.host)}</p></div>${action('更换头像','avatar','edit','compact')}</div></div>
     ${demo()&&me.user==='alice'?hint('演示主账户免密码，仅其他测试账户可修改密码和动态口令。'):''}
     <div class="card settings-list">
     ${setting('key','登录密码','更新后会注销其他设备并撤销 SFTP 授权。',action('修改','password','','compact'))}
     ${setting('mail','邮箱',delivery.profile.mail.email||'还未绑定邮箱',action('管理','nav','','compact','data-tab="notifications"'))}
     ${setting('shield','二步验证',me.emailOTP?'已启用邮箱验证码':me.mfa?'已启用 TOTP 身份验证器':'可选 TOTP 或邮箱验证码，提供一次性恢复码。',me.mfa?action('停用','disableMFA','','compact'):action('身份验证器','mfa','','compact')+action('邮箱','enableMail','','compact'))}
     ${me.transport?setting('network',me.remote?'远程访问 · 浏览器连接':'浏览器连接',esc(me.transport),''):''}
     ${setting('lock','其他会话','30 分钟无操作或登录满 12 小时后会话失效。',action('全部注销','signoutOthers','','compact'))}
     ${setting('logout','当前会话','退出并返回登录界面。',action('退出登录','logout','','compact red'))}
     </div>`
    break
   case 'sftp':html=devices.html();break
   case 'notifications':
    html=notificationSettings(delivery);break
   case 'shortcuts':html='<div class="shortcut-editor"></div>';break
   case 'desktop':
    html='<div class="theme-editor"></div>'
    break
  }
  w.html(`<div class="split preferences"><aside class="nav">${nav}</aside><div class="page"><h2>${sections[tab][1]}</h2>${html}</div></div>`)
  if(tab==='shortcuts'&&!w.closed)stopEditor=shortcutEditor($('.shortcut-editor',w.body),place)
  if(tab==='desktop'&&!w.closed)stopEditor=themeEditor($('.theme-editor',w.body))
 }
 const update=async(action,x)=>{
  const result=await api('account',{action,...x})
  if(result.session)state.me=result.session
  return result
 }
 w.act=async(act,b)=>{
  if(act==='nav'){tab=b.dataset.tab;if(tab==='sftp')return devices.load();draw();return}
  if(tab==='sftp')return devices.act(act,b)
  if(act==='avatar'){await changeAvatar();draw();return}
  if(act.startsWith('push-')){
   try{await pushAction(act,b,delivery)}finally{delivery=await api('notifications');draw()}
   return
  }
  if(act==='logout')return signOut()
  let result
  if(act==='enableMail'){
   if(!delivery.profile.mail.email){tab='notifications';draw();notice('请先验证收件邮箱');return}
   const pending=await dialog('启用邮箱二步验证',hint('验证码将发送到 '+delivery.profile.mail.email+'。启用后会撤销设备令牌。'),{ok:'发送验证码',submit:()=>sendCode('enable')})
   if(!pending)return
   result=await dialog('确认启用邮箱验证',field('邮件验证码','otp','','text','required inputmode="numeric" pattern="[0-9]{6}"'),{ok:'启用',submit:x=>update('enableMail',{otp:x.otp,challenge:pending.challenge})})
   if(result)await secret(view,'保存恢复码',result.recovery.join('\n'),'每条只能用一次，请保存在 NAS 之外。','zslm-nas-recovery.txt')
  }else if(act==='mfa'){
   const pending=await dialog('启用双因素验证',hint('请用身份验证器添加基于时间的一次性口令。启用时会撤销现有设备令牌。'),{ok:'获取密钥',submit:x=>update('prepareMFA',x)})
   if(!pending)return
   result=await dialog('绑定身份验证器',hint('请在 5 分钟内用身份验证器扫码，或手动输入密钥。选择 TOTP、SHA-1、6 位数字和 30 秒周期。请勿分享二维码或密钥。')+
    authQR(pending.qr,pending.qrSide)+`<small>${esc(pending.issuer)} · ${esc(pending.label)}</small><div class="codebox mono">${esc(pending.secret)}</div>`+field('当前动态口令','otp','','text','inputmode="numeric" pattern="[0-9]{6}" required'),
    {ok:'验证并启用',submit:x=>update('enableMFA',x)})
   if(result)await secret(view,'保存恢复码',result.recovery.join('\n'),'只显示一次。每条可用一次，请保存在与 NAS 分离的安全位置。','zslm-nas-recovery.txt')
  }else if(act==='password'){
   result=await dialog('修改密码',strongField('新密码')+field('再次输入新密码','repeat','','password','required')+
    (state.me.ssh?state.me.separateSSH?check('将新密码同时用于 SSH 和 sudo','shared'):hint('新密码也将用于 SSH 和 sudo。不能含冒号，最多 128 字节。'):''),{ok:'更新密码',
    submit:x=>{if(x.newPassword!==x.repeat)throw Error('两次输入不一致');delete x.repeat;x.shared=!!x.shared;return update(act,x)}})
  }else{
   let challenge
   if(act==='disableMFA'&&state.me.emailOTP){
    try{challenge=(await sendCode('disable')).challenge}catch{notice('邮件暂未送达，可使用恢复码',true)}
   }
   const label=({disableMFA:'停用二步验证',signoutOthers:'注销其他会话'})[act]
   const desc=({disableMFA:'二步验证、未使用的恢复码与设备令牌将全部失效。',signoutOthers:'其他浏览器的登录将立即失效。'})[act]
   result=await dialog(label,hint(desc,'warning')+(act==='disableMFA'?field(state.me.emailOTP?'邮件验证码或恢复码':'当前动态口令或恢复码','otp','','text','required'):''),
    {ok:'确认',danger:true,submit:x=>update(act,{...x,challenge})})
  }
  if(result){draw();notice(result.systemError||'账户设置已更新',!!result.systemError)}
 }
 w.navigate=p=>{place=p.place;if(Object.hasOwn(sections,p.tab))tab=p.tab;if(tab==='sftp')return devices.load();draw()}
 w.refresh=async()=>{state.me=await api('session');if(!state.me.user)expire();else{delivery=await api('notifications');draw()}}
 if(tab==='sftp')await devices.load();else draw()
}
