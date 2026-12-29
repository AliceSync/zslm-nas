import {$,$$,api,admin,demo,state,icon,esc,fmt,date,action,tool,field,dialog,view,hint,badge,pill,notice,pre,check,select,roleLabels,roleName,strongField,openApp,copyText,localDownload,pathURL,defaultDir,empty,attempt,expire,signOut} from './core.js'
import {bindPaths,pathField,modes} from './files.js'
import {labelEvent,sync} from './overview.js'
import {changeAvatar,notificationSettings,pushAction,sendCode} from './profile.js'
import {configurePort} from './ports.js'
import {avatar} from './icons.js'

const tabs=(labels,key)=>`<div class="tabs">${Object.entries(labels).map(([k,t])=>`<button class="${k===key?'active':''}" data-act="tab" data-tab="${k}">${t}</button>`).join('')}</div>`
const title=(t,txt,more='')=>`<div class="section-title"><div><h2>${esc(t)}</h2><small>${esc(txt)}</small></div><div class="toolbar">${more}</div></div>`
const nameField=label=>field(label,'name','','text','required pattern="[a-z][a-z0-9_\\-]{0,30}" placeholder="小写字母开头，最长 31 位"')
const authQR=path=>path?`<svg class="otp-qr" viewBox="0 0 53 53" role="img" aria-label="身份验证器绑定二维码"><rect width="53" height="53" fill="white"/><path fill="black" d="${esc(path)}"/></svg>`:''
const davModes={read:'只读',submit:'仅投递',inherit:'沿用账户权限'}
const permissions=['浏览','读取','新建','修改','删除']
const subjectLabel=s=>s==='*'?'所有非管理员与插件':s.replace(/^group:/,'组 · ').replace(/^user:/,'用户 · ').replace(/^plugin:/,'插件 · ')

export async function policy(w,params={}){
 let tab=params.path?'rules':params.tab||'users',data
 const load=async()=>{data=await api('policy');draw()}
 const save=async (op,values)=>{
  data=await api('policy',{action:op,revision:data.revision,...values})
  return true
 }
 function draw(){
  const {users,groups,rules}=data
  const labels={users:'用户',groups:'用户组',rules:'路径权限',evaluate:'权限查询'}
  let body=''
  if(tab==='users'){
   body=title('本机应用账户',users.length+(state.me.managed?' 个账户 · 仅管理员可激活个人 SSH 账户':' 个账户 · 仅用于网页与文件共享'),action('新建用户','addUser','plus','primary'))+
    `<div class="table-wrap adapt"><table><thead><tr><th>用户名</th><th>角色</th><th>所属组</th><th>安全状态</th><th></th></tr></thead><tbody>
    ${users.map((u,i)=>`<tr data-i="${i}"><td><div class="line">${avatar(28,u.name===state.me.user)}<b>${esc(u.name)}</b>${u.name===state.me.user?badge('自己'):''}</div></td>
     <td data-label="角色">${roleName(u.role)}</td><td data-label="所属组"><div class="chips">${u.groups?.map(g=>badge(g,'gray')).join('')||'—'}</div></td>
     <td data-label="安全状态"><div class="chips">${u.disabled?pill('已停用','red'):pill('正常')}${u.mfa?badge('2FA'):''}${u.dav?badge('DAV'):''}${u.downloads?badge('下载'):''}</div></td>
     <td class="actions"><div class="toolbar">${u.name===state.me.user?action('个人设置','self','settings','compact'):tool('edit','角色、组与停用','updateUser')+tool('key','重置密码','resetPassword')+(u.mfa?tool('shield','重置双因素验证','clearMFA'):'')+(u.dav?tool('lock','撤销全部设备令牌','revokeApps'):'')}</div></td></tr>`).join('')}
    </tbody></table></div>`+
    hint('管理员拥有全部权限。用户按路径授权，远程下载需额外开启。'+(state.me.managed?' 新管理员首次网页登录时自动开通 SSH 与 sudo。':''))
  }else if(tab==='groups'){
   body=title('用户组','编辑用户时可以将其加入多个组。',action('新建组','addGroup','plus','primary'))+
    (groups.length?`<div class="grid2">${groups.map((g,i)=>{
     const members=users.filter(u=>u.groups?.includes(g))
     return `<div class="card stack" data-i="${i}"><div class="line"><span class="mini-icon">${icon('users')}</span><h3 class="grow">${esc(g)}</h3>${tool('trash','删除空组','removeGroup')}</div>
     <div class="chips">${members.map(u=>badge(u.name,'gray')).join('')||'<small>尚无成员</small>'}</div><div class="space-between"><small>${rules.filter(r=>r.subject==='group:'+g).length} 条路径规则</small>${action('授权','groupRule','shield','compact')}</div></div>`
    }).join('')}</div>`:empty('暂无用户组','users'))
  }else if(tab==='rules'){
   body=title('文件与目录权限','默认向下继承。仅当前路径的允许项不会自动授予下级。',action('新建规则','rule','plus','primary'))+
   hint('允许项按用户和组叠加，显式拒绝优先。授权子目录时，需要为每一级父目录授予浏览权限。插件的读取范围由插件中心定义，此处只能拒绝。')+
   (rules.length?`<div class="table-wrap adapt"><table><thead><tr><th>路径与主体</th><th>允许</th><th>拒绝</th><th></th></tr></thead>
    <tbody>${rules.map((r,i)=>`<tr data-i="${i}"><td><div class="stack-info" title="${esc(r.path)}"><strong>${esc(r.path)}</strong><small>${esc(subjectLabel(r.subject))}</small></div></td>
     <td data-label="允许">${r.allow?badge(modes(r.allow),'green')+(r.selfOnly?' <small>仅当前路径</small>':''):'—'}</td><td data-label="拒绝">${r.deny?badge(modes(r.deny),'red'):'—'}</td>
     <td class="actions"><div class="toolbar">${tool('edit','编辑规则','editRule')}${tool('trash','移除规则','removeRule')}</div></td></tr>`).join('')}</tbody></table></div>`:empty('没有路径权限规则','shield'))
  }else{
   body=title('查询有效权限','计算用户组、继承规则、拒绝项和角色限制共同生效的结果。')+
    `<form class="card stack access-check">${select('用户或插件','user',{...Object.fromEntries(users.map(v=>[v.name,v.name+' · '+roleName(v.role)])),'plugin:index':'插件 · 文件索引','plugin:dedup':'插件 · 重复文件检查','plugin:verify':'插件 · 完整性校验'},users.find(u=>u.role!=='admin')?.name)}
    ${pathField('目标路径','path',defaultDir(),'any')}<div class="line"><button class="btn primary">查询权限</button></div>
    <div class="permission-result"></div></form>`
  }
  w.html(`<div class="page">${tabs(labels,tab)}${body}</div>`)
  const form=$('.access-check',w.body)
  if(form){
   bindPaths(form)
   form.oninput=form.onchange=()=>$('.permission-result',form).replaceChildren()
   form.onsubmit=e=>{
    e.preventDefault()
    attempt(async()=>{
     const result=await api('access?'+new URLSearchParams(new FormData(form)))
     if(result.user!==form.elements.user.value||result.path!==form.elements.path.value)return
     const info=[]
     if(result.disabled)info.push(hint('账户已停用，或该插件尚未启用。','warning'))
     else if(result.role==='admin')info.push(hint('管理员有全部应用权限。目录保护与磁盘边界对管理员仍然生效。'))
     else if(result.scope==='outside')info.push(hint('目标不在插件授权范围内。','warning'))
     else if(result.scope==='source')info.push(hint('输入目录 '+result.root+'。插件只能接收扫描任务所需的元数据或只读内容。'))
     else if(result.scope==='output')info.push(hint('报告目录 '+result.root+'。仅允许代理新建报告，插件不能列出或下载已有报告。'))
     if(result.missingBrowse)info.push(hint('路径中首先缺少浏览权限的位置为 '+result.missingBrowse+'。','warning'))
     if(result.denied)info.push(hint('显式拒绝优先，已拒绝 '+modes(result.denied)+'。','warning'))
     if(result.pinned)info.push(hint('此路径或其下级有权限关联，不能直接移动或删除。'))
     const rows=result.matches.map(r=>`<tr><td class="selectable">${esc(r.path)}</td><td>${esc(subjectLabel(r.subject))}</td><td>${result.role==='plugin'?'—':modes(r.allow)}</td><td>${modes(r.deny)}</td></tr>`)
     $('.permission-result',form).innerHTML=`<div class="stack compact">
      <div class="chips">${permissions.map((p,i)=>badge(p,(result.effective&(1<<i))?'green':(result.denied&(1<<i))?'red':'gray')).join('')}</div>
      <p>有效权限 · ${modes(result.effective)}</p>${info.join('')}
      ${rows.length?`<b>命中的路径规则</b><div class="table-wrap"><table><thead><tr><th>路径</th><th>授权对象</th><th>允许</th><th>拒绝</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`:''}
      <small>仅判断应用策略，不检查路径是否存在。移动文件还需读取、删除权限及目标目录的新建权限。</small>
     </div>`
    })
   }
  }
 }
 const editUser=u=>dialog(u?'编辑 · '+u.name:'新建用户',
   (u?'':nameField('用户名')+strongField())+select('角色','role',roleLabels,u?.role||'member')+
   check('允许用户使用远程下载（还需目录新建权限）','downloads',u?.downloads)+
   (data.groups.length?`<div class="stack compact"><span class="label">所属组</span><div class="checklist">${data.groups.map(g=>check(g,'groups',u?.groups?.includes(g),g)).join('')}</div></div>`:'')+
   (u?check('停用此用户','disabled',u.disabled)+hint('保存会撤销此用户的登录会话与 WebDAV 令牌，并取消进行中的下载。','warning'):''),
   {ok:'保存',ready:f=>{
     const {role,downloads}=f.elements
     role.onchange=()=>{downloads.disabled=role.value!=='member';downloads.closest('label').hidden=downloads.disabled}
     role.onchange()
    },submit:(x,fd)=>save(u?'updateUser':'addUser',{name:u?.name||x.name,newPassword:x.newPassword,role:x.role,downloads:x.role==='member'&&!!x.downloads,groups:fd.getAll('groups'),disabled:!!x.disabled})})

 async function rule(path=defaultDir(),subject='',old=null){
  const subjects={}
  for(const u of data.users.filter(u=>u.role!=='admin'))subjects['user:'+u.name]='用户 · '+u.name
  for(const g of data.groups)subjects['group:'+g]='组 · '+g
  for(const id of ['index','dedup','verify'])subjects['plugin:'+id]='插件 · '+id
  subjects['*']='所有非管理员与插件'
  const settings=permissions.map((p,i)=>select(p,'bit'+i,{'0':'继承','1':'允许','2':'拒绝'},String(old?.allow&(1<<i)?1:old?.deny&(1<<i)?2:0))).join('')
  const ok=await dialog(old?'修改路径规则':'新建路径规则',
   (old?`<div class="codebox">${esc(old.path)} · ${esc(subjectLabel(old.subject))}</div>`:
    pathField('文件或目录','path',path,'any')+select('授权对象','subject',subjects,subject))+
   `<div class="permission-grid">${settings}</div>`+
   check('允许项仅对当前路径生效','selfOnly',old?.selfOnly)+
   hint('父目录只勾选浏览并限制在当前路径，即可隐藏未单独授权的同级项目。拒绝始终向下继承。同一对象与路径只保留一条规则。'),
   {ok:'保存规则',wide:true,ready:form=>{
    bindPaths(form)
    const sel=form.elements.subject
    const update=()=>{
     const plugin=(old?.subject||sel?.value||'').startsWith('plugin:')
     form.elements.selfOnly.disabled=plugin
     if(plugin)form.elements.selfOnly.checked=false
     $$('.permission-grid select',form).forEach(x=>{x.options[1].disabled=plugin;if(plugin&&x.value==='1')x.value='0'})
    }
    if(sel)sel.onchange=update
    update()
   },submit:x=>{
    const rule={path:old?.path||x.path,subject:old?.subject||x.subject,allow:0,deny:0}
    permissions.forEach((_,i)=>{const a=x['bit'+i];if(a==='1')rule.allow|=1<<i;if(a==='2')rule.deny|=1<<i})
    rule.selfOnly=!!rule.allow&&x.selfOnly==='yes'
    return save('rule',{rule})
   }})
  if(ok){tab='rules';draw();notice('权限规则已更新')}
 }
 w.act=async(act,b)=>{
  if(act==='tab'){tab=b.dataset.tab;draw();return}
  const i=Number(b.closest('[data-i]')?.dataset.i)
  const u=data.users[i],g=data.groups[i],r=data.rules[i]
  let ok
  switch(act){
   case 'self':return openApp('settings',{tab:'account'})
   case 'addUser':ok=await editUser();break
   case 'updateUser':ok=await editUser(u);break
   case 'revokeApps':ok=await dialog('撤销设备访问',hint('将撤销 '+u.name+' 的所有 WebDAV 设备令牌。网页登录保留。','warning'),{danger:true,ok:'撤销授权',submit:x=>save(act,{name:u.name,...x})});break
   case 'resetPassword':case 'clearMFA':
    ok=await dialog(act==='clearMFA'?'重置双因素验证':'重置登录密码',
     hint('将为 '+u.name+' 重置凭据，并撤销该账户的全部登录会话和 WebDAV 令牌。','warning')+(act==='resetPassword'?strongField('新密码'):''),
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

const prefs={coast:'夏日海岸',dusk:'暮色海岸',plain:'柔和渐变'}
export function applyPrefs(){
 const name=localStorage.getItem('wallpaper')||'coast'
 document.body.classList.toggle('dusk',name==='dusk')
 document.body.classList.toggle('plain',name==='plain')
 document.body.classList.toggle('no-shortcuts',localStorage.getItem('showShortcuts')==='no')
}
const setting=(ico,t,copy,button)=>`<div class="setting"><span class="mini-icon">${icon(ico,18)}</span><div class="grow"><strong>${esc(t)}</strong><p>${esc(copy)}</p></div><div class="toolbar">${button}</div></div>`

async function secret(title,text,description,filename=''){
 return view(title,hint(description,'warning')+`<div class="codebox mono">${esc(text)}</div><div class="toolbar">${action('复制','copy','copy')}${filename?action('保存到本机','save','download'):''}</div>`,{
  ready:form=>{
   $('[data-act=copy]',form).onclick=()=>attempt(()=>copyText(text))
   if(filename)$('[data-act=save]',form).onclick=()=>localDownload(filename,text,'text/plain')
  }
 })
}

export async function settings(w,params={}){
 let tab=params.tab||'account',delivery=await api('notifications')
 const sections={account:['user','账户安全'],notifications:['bell','邮箱与推送'],dav:['folders','WebDAV'],desktop:['grid','桌面外观'],about:['info','关于系统']}
 function draw(){
  const me=state.me
  const nav=Object.entries(sections).map(([k,[i,l]])=>`<button class="${tab===k?'active':''}" data-act="nav" data-tab="${k}">${icon(i,17)}${l}</button>`).join('')
  const url=location.origin+'/dav/'
  let html=''
  switch(tab){
   case 'account':
    html=`<div class="card"><div class="line">${avatar(54)}<div class="grow"><h2>${esc(me.user)}</h2><p>${roleName(me.role)} · ${esc(state.overview?.host)}</p></div>${action('更换头像','avatar','edit','compact')}</div></div>
     ${demo()&&me.user==='alice'?hint('演示主账户免密码，仅其他测试账户可修改密码和动态口令。'):''}
     <div class="card settings-list">
     ${setting('key','登录密码','更新后会注销其他设备并撤销 WebDAV 令牌。',action('修改','password','','compact'))}
     ${me.ssh?setting('terminal','SSH 与 sudo',me.separateSSH?'使用独立密码。修改网页密码时可恢复共用。':'默认与网页登录密码同步。',action('配置','ssh','','compact')):''}
     ${setting('mail','邮箱',delivery.profile.mail.email||'还未绑定邮箱',action('管理','nav','','compact','data-tab="notifications"'))}
     ${setting('shield','二步验证',me.emailOTP?'已启用邮箱验证码':me.mfa?'已启用 TOTP 身份验证器':'可选 TOTP 或邮箱验证码，提供一次性恢复码。',me.mfa?action('停用','disableMFA','','compact'):action('身份验证器','mfa','','compact')+action('邮箱','enableMail','','compact'))}
     ${me.ports?setting('network','网页管理端口','HTTPS 入口与 80、443 自动跳转',action('配置','ports','','compact')):''}
     ${me.transport?setting('network',me.remote?'远程访问 · 浏览器连接':'浏览器连接',esc(me.transport),''):''}
     ${setting('lock','其他会话','30 分钟无操作或登录满 12 小时后会话失效。',action('全部注销','signoutOthers','','compact'))}
     ${setting('logout','当前会话','退出并返回登录界面。',action('退出登录','logout','','compact red'))}
     </div>`
    break
   case 'notifications':
    html=notificationSettings(delivery);break
   case 'dav':
    html=`<div class="card stack"><div class="line">${icon('folders',23)}<h3 class="grow">网络文件访问</h3>${pill(me.dav?'已授权':'未授权',me.dav?'green':'gray')}</div>
     <p>在支持 WebDAV 的客户端中输入以下地址，用户名使用 ${esc(me.user)}，密码使用此处生成的独立令牌。</p>
     <div class="codebox">${esc(url)}</div>
     <div class="toolbar">${action('复制地址','url','copy','compact')}${action('添加设备','dav','plus','compact primary')}${me.devices?.length?action('全部撤销','revokeDAV','trash','compact red'):''}</div></div>
     ${me.devices?.length?`<div class="card settings-list">${me.devices.map(t=>`<div class="setting dav-device">
      ${icon('folders',21)}<div class="grow"><div class="chips"><b>${esc(t.label)}</b>${badge(davModes[t.mode])}${t.active?'':badge('已过期','gray')}</div>
      <code>${esc(t.root)}</code><small>${esc(date(t.expires))} 到期</small></div>
      ${action('撤销','revokeOne','','compact red','data-id="'+esc(t.id)+'"')}</div>`).join('')}</div>`:''}
     ${hint('每个账户最多授权 8 台设备。客户端根目录映射到指定目录，权限始终受账户规则限制。暂不支持文件锁。')}
     ${demo()?hint('演示地址仅供本机测试。正式环境使用 HTTPS，请先核对证书指纹。','warning'):hint('令牌持有人可以访问已授权文件。请通过已验证的 HTTPS 网络使用，丢失后立即撤销。','warning')}`
    break
   case 'desktop':
    html=`<div class="grid3 themes">${Object.entries(prefs).map(([k,n])=>`<button class="swatch ${k} ${(localStorage.getItem('wallpaper')||'coast')===k?'chosen':''}" data-act="wallpaper" data-name="${k}"><span></span>${esc(n)}</button>`).join('')}</div>
    <div class="card settings-list">${setting('grid','桌面快捷方式','仅在当前浏览器保存。',check('显示','show',localStorage.getItem('showShortcuts')!=='no'))}
    ${setting('vm','显示桌面','最小化所有窗口。',action('显示桌面','home','','compact'))}</div>
    ${hint('双击标题栏切换最大化，拖动标题栏移动窗口，拖动窗口右下角调整大小。Alt + M 最小化，Alt + 空格打开应用。')}`
    break
   default:
    html=`<div class="card"><div class="about"><img src="/logo.svg" alt=""><h2>作死Nas</h2><p>v${esc(me.version)} · MIT License</p></div>
     <p>非盈利组织作死联萌 · zslm.org</p><p>github.com/AliceSync/zslm-nas</p><hr>
     <p>${demo()?'本机演示仅使用临时文件夹和模拟主机。退出程序后数据会清理。':'作死Nas 使用独立的网页服务与主机代理，可在 Debian 13 上部署。'} 界面资源均随程序离线提供。</p></div>
     ${hint('请定期验证独立备份，限制管理端口的网络访问范围。错误操作、恶意删除和整机故障都可能造成数据丢失。','warning')}`
  }
  w.html(`<div class="split preferences"><aside class="nav">${nav}</aside><div class="page"><h2>${sections[tab][1]}</h2>${html}</div></div>`)
  const show=$('[name=show]',w.body)
  if(show)show.onchange=()=>{localStorage.setItem('showShortcuts',show.checked?'yes':'no');applyPrefs()}
 }
 const update=async(action,x)=>{
  const result=await api('account',{action,...x})
  if(result.session)state.me=result.session
  return result
 }
 w.act=async(act,b)=>{
  if(act==='nav'){tab=b.dataset.tab;draw();return}
  if(act==='avatar'){await changeAvatar();draw();return}
  if(act.startsWith('push-')){
   try{await pushAction(act,b,delivery)}finally{delivery=await api('notifications');draw()}
   return
  }
  if(act==='ssh')return openApp('system',{tab:'ssh'})
  if(act==='ports')return configurePort()
  if(act==='logout')return signOut()
  if(act==='home')return openApp('home')
  if(act==='url')return copyText(location.origin+'/dav/')
  if(act==='wallpaper'){localStorage.setItem('wallpaper',b.dataset.name);applyPrefs();draw();return}
  let result
  if(act==='enableMail'){
   if(!delivery.profile.mail.email){tab='notifications';draw();notice('请先验证收件邮箱');return}
   const pending=await dialog('启用邮箱二步验证',hint('验证码将发送到 '+delivery.profile.mail.email+'。启用后会撤销设备令牌。'),{ok:'发送验证码',submit:()=>sendCode('enable')})
   if(!pending)return
   result=await dialog('确认启用邮箱验证',field('邮件验证码','otp','','text','required inputmode="numeric" pattern="[0-9]{6}"'),{ok:'启用',submit:x=>update('enableMail',{otp:x.otp,challenge:pending.challenge})})
   if(result)await secret('保存恢复码',result.recovery.join('\n'),'每条只能用一次，请保存在 NAS 之外。','zslm-nas-recovery.txt')
  }else if(act==='mfa'){
   const pending=await dialog('启用双因素验证',hint('请用身份验证器添加基于时间的一次性口令。启用时会撤销现有设备令牌。'),{ok:'获取密钥',submit:x=>update('prepareMFA',x)})
   if(!pending)return
   result=await dialog('绑定身份验证器',hint('请在 5 分钟内用身份验证器扫码，或手动输入密钥。选择 TOTP、SHA-1、6 位数字和 30 秒周期。请勿分享二维码或密钥。')+
    authQR(pending.qr)+`<small>账户名称 · ${esc(pending.label)}</small><div class="codebox mono">${esc(pending.secret)}</div>`+field('当前动态口令','otp','','text','inputmode="numeric" pattern="[0-9]{6}" required'),
    {ok:'验证并启用',submit:x=>update('enableMFA',x)})
   if(result)await secret('保存恢复码',result.recovery.join('\n'),'只显示一次。每条可用一次，请保存在与 NAS 分离的安全位置。','zslm-nas-recovery.txt')
  }else if(act==='dav'){
   const modes=davModes
   result=await dialog('添加 WebDAV 设备',
    field('设备名称','label','','text','required maxlength="40" placeholder="例如 旅行笔记本"')+
    pathField('根目录','root',defaultDir()||'/')+
    `<div class="form-grid">${select('访问模式','mode',modes,'read')}${select('有效期','days',{1:'1 天',7:'7 天',30:'30 天',90:'90 天',365:'365 天'},'30')}</div>`+
    hint('仅投递模式可查看名称、创建新文件或文件夹。无法读取文件内容、覆盖或删除。指定目录在授权期间不能移动。填入 / 可映射全部已授权存储卷。','warning'),
    {ok:'生成令牌',ready:bindPaths,submit:x=>update('dav',{...x,days:Number(x.days)})})
   if(result?.token)await secret('WebDAV 应用令牌',result.token,'请立即复制到对应设备。关闭后无法再次查看，持有此令牌的客户端可使用该设备的 WebDAV 授权。')
  }else if(act==='revokeOne'){
   const device=state.me.devices.find(t=>t.id===b.dataset.id)
   if(device)result=await dialog('撤销设备授权',hint('撤销后，'+device.label+' 将无法继续使用现有令牌。其他设备不受影响。','warning'),
    {danger:true,ok:'撤销',submit:x=>update('revokeDAV',{...x,device:device.id})})
  }else if(act==='password'){
   result=await dialog('修改密码',strongField('新密码')+field('再次输入新密码','repeat','','password','required')+
    (state.me.ssh?state.me.separateSSH?check('将新密码同时用于 SSH 和 sudo','shared'):hint('新密码也将用于 SSH 和 sudo。不能含冒号，最多 128 字节。'):''),{ok:'更新密码',
    submit:x=>{if(x.newPassword!==x.repeat)throw Error('两次输入不一致');delete x.repeat;x.shared=!!x.shared;return update(act,x)}})
  }else{
   let challenge
   if(act==='disableMFA'&&state.me.emailOTP){
    try{challenge=(await sendCode('disable')).challenge}catch{notice('邮件暂未送达，可使用恢复码',true)}
   }
   const label=({disableMFA:'停用二步验证',signoutOthers:'注销其他会话',revokeDAV:'撤销 WebDAV 令牌'})[act]
   const desc=({disableMFA:'二步验证、未使用的恢复码与设备令牌将全部失效。',signoutOthers:'其他浏览器的登录将立即失效。',revokeDAV:'所有设备的 WebDAV 令牌将失效。'})[act]
   result=await dialog(label,hint(desc,'warning')+(act==='disableMFA'?field(state.me.emailOTP?'邮件验证码或恢复码':'当前动态口令或恢复码','otp','','text','required'):''),
    {ok:'确认',danger:true,submit:x=>update(act,{...x,challenge})})
  }
  if(result){draw();notice(result.systemError||'账户设置已更新',!!result.systemError)}
 }
 w.navigate=p=>{if(sections[p.tab])tab=p.tab;draw()}
 w.refresh=async()=>{state.me=await api('session');if(!state.me.user)expire();else{delivery=await api('notifications');draw()}}
 draw()
}

export async function events(w){
 let events=[],filtered=[]
 const load=async()=>{
  events=await api('events')
  w.html(`<div class="page">${title('活动日志',admin()?'最近 500 条记录 · 仅显示操作元数据':'显示当前账户最近的操作。',action('导出 JSON','export','download'))}
   <div class="toolbar"><label class="finder grow">${icon('search',16)}<input type="search" aria-label="筛选日志" placeholder="搜索用户、操作、目标"></label>
   <select aria-label="按结果筛选" class="result-filter"><option value="">全部状态</option><option value="yes">成功</option><option value="no">失败</option></select></div>
   <div class="log-list"></div></div>`)
  function filter(){
   const q=$('input',w.body).value.toLowerCase(),filter=$('select',w.body).value
   filtered=events.filter(e=>(!filter||e.ok===(filter==='yes'))&&[e.user,e.target,e.action,labelEvent(e.action),e.source].join(' ').toLowerCase().includes(q))
   $('.log-list',w.body).innerHTML=filtered.length?`<div class="table-wrap adapt"><table><thead><tr><th>时间</th><th>账户与来源</th><th>操作与目标</th><th>结果</th></tr></thead><tbody>${filtered.map((e,i)=>`<tr class="clickable" data-act="detail" data-i="${i}"><td>${date(e.time)}</td>
    <td><div class="stack-info"><strong>${esc(e.user)}</strong><small>${esc(e.source)}</small></div></td>
    <td><div class="stack-info"><strong>${esc(labelEvent(e.action))}</strong><small>${esc(e.target)}</small></div></td><td>${e.ok?pill('成功'):pill('失败','red')}</td>
   </tr>`).join('')}</tbody></table></div>`:empty('没有匹配的记录','log')
  }
  $('input',w.body).oninput=filter;$('select',w.body).onchange=filter;filter()
 }
 w.act=(act,b)=>{
  if(act==='export')localDownload('zslm-nas-events.json',JSON.stringify(filtered,null,2))
  else view('事件详情',pre(JSON.stringify(filtered[Number(b.dataset.i)],null,2)))
 }
 w.refresh=load;await load()
}
