import {$,state,admin,demo,api,serverNow,icon,esc,action,tool,pill,hint,openApp,notice,field,select,check,copyText,defaultDir,date,loading} from './core.js'
import {pathField,bindPaths} from './files.js'

const labels={webdav:'WebDAV',smb:'SMB',nfs:'NFS',ftp:'FTP',dlna:'DLNA',sftp:'SFTP'}
const modes={read:'只读',add:'读取与新建'}
const configs={
 webdav:['HTTPS · 跟随管理端口','使用独立共享账户连接，支持文件浏览、读写和仅投递。写入受个人目录配额限制。'],
 smb:['SMB 3 · TCP 445','适用于 Windows、macOS 和 Linux 网络共享。独立账户要求加密，访客模式需客户端允许。'],
 ftp:['显式 FTPS · TCP 21','请选择 FTP 显式 TLS 和被动模式。数据端口 50000 至 50031，连接前核对专用证书指纹。'],
 nfs:['NFSv4 · TCP 2049','按设备地址授权，所有客户端用户映射为同一只读身份。传输未加密，请只在可信内网使用。']
}
const permissions={read:'只读',write:'读写',submit:'仅投递'}
const urlFor=g=>({webdav:location.origin+'/dav/'+g.name+'/',smb:`\\\\${g.host}\\${g.name}`,nfs:`${g.host}:/${g.name}`,ftp:`ftp://${g.host}:21`})[g.protocol]
const shortIP=text=>text.split(/[\s,，]+/).filter(Boolean)
const stamp=g=>!g.enabled?'已停用':g.expires&&Date.parse(g.expires)<serverNow()?'已过期':'已启用'
const who=g=>g.protocol==='nfs'?'按设备地址授权':g.guest?g.protocol==='ftp'?'访客 · zs_'+g.name:'访客只读':'zs_'+g.name
function directoryShares(tab,info){
 const {shares,engine}=info
 const [header,detail]=configs[tab],native=tab!=='webdav'
 const on=shares.some(g=>stamp(g)==='已启用')
 const label=!engine.installed?'待安装':!on?'已关闭':!engine.running?'未就绪':demo()&&native?'演示配置':'已启用'
 return `<div class="card stack">
   <div class="line wrap"><span class="mini-icon mint">${icon('shares',23)}</span>
    <div class="stack-info grow"><strong>${labels[tab]}</strong><small>${header}</small></div>
    ${pill(label,engine.running?'green':on?'red':'gray')}</div>
   <p>${detail}</p>
   ${engine.fingerprint?`<div class="mono-note selectable">SHA-256 · ${esc(engine.fingerprint)}</div>`:''}
   ${engine.warning?hint(engine.warning,'warning'):''}
   ${native?`<div class="toolbar wrap">${!engine.installed?action('安装组件','installShare','plus','primary compact',`data-service="${tab}"`):''}
    ${on&&engine.installed?action('重新启动','retryShare','restart','compact'):''}${action('服务日志','shareLog','log','compact')}</div>`:''}
  </div>
  <div class="space-between wrap"><div class="stack-info"><strong>目录授权</strong><small>已配置 ${shares.length} 项 · 最多 16 项</small></div>
  ${action('添加共享','newShare','plus','primary compact',engine.installed&&shares.length<16?'':'disabled')}</div>
  ${shares.map(g=>{
   const meta=`data-id="${esc(g.id)}"`,label=stamp(g),expires=g.expires?' · '+date(g.expires)+' 到期':''
   return `<article class="card stack shared-dir">
    <div class="space-between wrap"><div class="stack-info grow"><strong>${esc(g.name)} ${pill(label,label==='已启用'?'green':'gray')}</strong>
     <small>${permissions[g.mode]} · ${esc(who(g))}${esc(expires)}</small></div>
     <div class="toolbar">${tool('edit','修改授权','editShare',meta)}${!g.guest?tool('key','重置共享密码','rotateShare',meta):''}
      ${tool(g.enabled?'stop':'play',g.enabled?'停用':'启用','toggleShare',meta)}${tool('trash','撤销共享','deleteShare',meta)}</div></div>
    <dl class="kv"><dt>授权目录</dt><dd>${esc(g.root)}</dd><dt>允许的设备</dt><dd>${esc(g.clients?.join('、')||'凭共享密码访问')}</dd></dl>
    <div class="line"><code class="mono-note grow selectable">${esc(urlFor(g))}</code>${tool('copy','复制地址','shareURL',meta)}</div>
   </article>`
  }).join('')||hint('添加一项授权，选择客户端可访问的目录。撤销共享会保留原文件。')}
  ${native?hint('每次调整会断开此协议的现有会话。请勿将内网服务端口映射到公网。'):''}`
}
function grantEditor(dialog,tab,info,post,g={}){
 const native=tab!=='webdav',nfs=tab==='nfs'
 const ips=Object.fromEntries((info.interfaces||[]).map(i=>[i.host,i.name+' · '+i.host]))
 if(native&&!Object.keys(ips).length)throw Error('未找到可以监听的内网 IPv4 地址')
 const host=g.host||info.shares.find(g=>g.enabled)?.host
 const days=g.expires?Math.max(1,Math.round((Date.parse(g.expires)-Date.parse(g.created))/86400000)):0
 return dialog(g.id?'修改共享并重新授权':'添加 '+labels[tab]+' 共享',
  field('共享名称','name',g.name||'','text','required maxlength="24" pattern="[a-z][a-z0-9_\\-]{0,23}" placeholder="例如 photos"')+
  pathField('授权目录', 'root',g.root||'')+
  (native?select('监听地址','host',ips,host):'')+
  `<div class="form-grid pair">
  ${nfs?hint('NFS 使用设备地址授权。'):select('身份验证','auth',{key:'独立共享密码',guest:'访客访问'},g.guest?'guest':'key')}
  ${select('目录权限','mode',native?{read:'只读'}:permissions,g.mode||'read')}</div>`+
  field('允许的客户端 IPv4 · 多个用逗号分隔','clients',g.clients?.join(', ')||'','text',`maxlength="640" placeholder="${native?'192.168.1.60':'密码访问时可留空'}" ${native?'required':''}`)+
  (!native?field('有效天数 · 0 表示长期有效','days',days,'number','min="0" max="365" required'):'')+
  hint('授权包含该文件夹下所有内容，独立于网页账户的目录权限。访客访问仅限名单中的内网设备且只读。'+(g.id?'保存将替换旧授权和密码。':''),'warning')+
  check('我已核对共享范围及设备','review',false,'yes','required'),{
   ready:form=>{
    bindPaths(form)
    const {auth,mode,clients}=form.elements
    const changed=()=>{
     const guest=nfs||auth.value==='guest'
     clients.required=native||guest
     if(guest)mode.value='read'
     mode.disabled=guest
    }
    if(auth)auth.onchange=changed
    changed()
   },ok:'保存并启用',submit:x=>post(g.id?'update':'add',g.id,{name:x.name,root:x.root,mode:x.mode||'read',guest:nfs||x.auth==='guest',host:x.host,clients:shortIP(x.clients),days:Number(x.days||0)})
  })
}

export function sharePane(w,refresh,personal=false){
 const {dialog,view}=w
 let tab=personal?'sftp':'webdav',status,policy,info,seq=0,pending=true,warning=''
 const draw=()=>{if(!w.closed)refresh()}
 const html=()=>{
  const nav=personal?'':`<div class="tabs protocol-tabs">${Object.entries(labels).map(([id,label])=>`<button data-act="protocol" data-tab="${id}" class="${tab===id?'active':''}" aria-pressed="${tab===id}">${label}</button>`).join('')}</div>`
  if(state.me.remote)return hint('共享授权和独立凭据只在 NAS 直连入口管理。')
  if(tab==='sftp'&&!state.me.managed)return nav+hint('仅受管主机的直连入口支持 SFTP 设备配置。')
  if(pending)return nav+loading()
  if(warning)return nav+hint(warning,'warning')+action('重试','reloadShare','refresh','compact')
  return nav+(tab==='dlna'?media():tab==='sftp'?files():directoryShares(tab,info))
 }
 async function load(id=tab){
  if(personal)id='sftp'
  if(!Object.hasOwn(labels,id))id='webdav'
  tab=id
  const n=++seq
  pending=true;warning=''
  draw()
  if(state.me.remote)return
  try{
   const result=await (tab==='dlna'?Promise.all([api('media'),api('policy?view=subjects')]):api(tab==='sftp'?'sftp':'shares?protocol='+tab))
   if(n!==seq||w.closed)return
   if(tab==='dlna')[status,policy]=result
   else info=result
  }catch(e){if(n===seq)warning=e.message||'暂时无法读取共享配置'}
  finally{if(n===seq){pending=false;draw()}}
 }
 async function changeGrant(act,b){
  const selected=tab,revision=info.revision
  const post=(action,id,attrs)=>api('shares',{action,id,protocol:selected,revision,...attrs})
  const g=info.shares.find(g=>g.id===b.dataset.id)
  if(act==='shareURL'&&g)return copyText(urlFor(g))
  if(act==='shareLog')return openApp('events',{tab:'journal',unit:'zslm-nas-'+tab+'.service'})
  let answer
  if(act==='newShare'||act==='editShare')answer=await grantEditor(dialog,tab,info,post,g)
  else{
   const ops={deleteShare:['delete','撤销共享','撤销后客户端将无法继续使用此授权。原文件保留。'],
    rotateShare:['rotate','重置共享密码','旧密码立即失效，客户端需要填写新密码。'],
    toggleShare:g?.enabled?['disable','停用共享','停止访问，保留目录和密码。']:['enable','启用共享','使用原有授权和凭据重新提供服务。'],
    retryShare:['retry','重新启动','此协议的现有会话将断开。']}
   if(!Object.hasOwn(ops,act))return
   const [op,name,detail]=ops[act]
   answer=await dialog(name+' · '+(g?.name||labels[tab]),hint(detail,'warning'),{ok:name,danger:op==='delete',submit:()=>post(op,g?.id)})
  }
  if(!answer)return
  await load()
  const created=info.shares?.find(g=>g.id===answer.id)
  if(answer.password){
   const message=answer.engine?.warning
   await view('保存独立共享凭据',hint('此密码只显示一次。可在目录授权中重置密码。','warning')+
    (message?hint(message,'warning'):'')+
    `<dl class="kv"><dt>地址</dt><dd>${created?esc(urlFor(created)):'请查看目录授权'}</dd><dt>用户名</dt><dd>${esc(answer.login)}</dd></dl>
    <div class="line"><code class="mono-note grow selectable">${esc(answer.password)}</code>${tool('copy','复制密码','copyShareSecret')}</div>`,{
     ready:form=>{$('[data-act=copyShareSecret]',form).onclick=()=>copyText(answer.password)}})
  }else notice(answer.warning||answer.engine?.warning||'共享配置已更新',!!(answer.warning||answer.engine?.warning))
 }

 function media(){
  const g=status.share
  return `<div class="card stack">
    <div class="line"><span class="mini-icon mint">${icon('video',22)}</span>
     <div class="grow stack-info"><strong>DLNA 媒体库</strong><small>电视、音响和局域网播放器 · 只读</small></div>
     ${pill(!g?'未启用':status.running?'已启用':demo()?'演示配置':'未就绪',status.running?'green':'gray')}</div>
    ${g?`<dl class="kv"><dt>媒体目录</dt><dd>${esc(g.root)}</dd><dt>访问身份</dt><dd>${esc(g.user)}</dd><dt>允许的播放器</dt><dd>${esc(g.clients.join('、'))}</dd><dt>设备描述</dt><dd class="selectable">http://${esc(g.host)}:8200/device.xml</dd><dt>SSDP 发现</dt><dd>${status.discovery?'运行中':'未运行'}</dd></dl>`:''}
    ${status.warning?hint(status.warning,'warning'):''}
    <p>只共享选择的媒体目录。客户端需支持相应音视频编码，服务端不转码。局域网内可见服务广播，只有名单中的播放器可以浏览和播放。</p>
    <div class="toolbar">${action(g?'调整媒体库':'设置媒体库','configure','settings','primary compact')+action('管理账户与权限','policy','users','compact')+(g?action('关闭共享','disable','stop','compact'):'')}</div>
   </div>${hint('DLNA 使用明文 HTTP，IP 地址不能证明设备身份。请仅在可信且隔离的局域网使用，给播放器保留固定地址。切勿把 TCP 8200 或 UDP 1900 转发到公网。','warning')}`
 }
 function files(){
  const enabled=info.enabled
  const host=location.hostname
  const list=info.devices.map(d=>`<div class="setting dav-device">
   <span class="mini-icon">${icon('key')}</span>
   <div class="grow stack-info"><strong>${esc(d.label)} ${pill(d.active?modes[d.mode]:'已过期',d.active?'green':'gray')}</strong>
   <code>${esc(d.root)}</code><small>${esc(d.fingerprint)}</small><small>到期时间 · ${date(d.expires)}</small></div>
   ${tool('trash','撤销 '+d.label,'removeKey',`data-id="${esc(d.id)}"`)}</div>`).join('')
  return `<div class="card stack">
    <div class="line"><span class="mini-icon mint">${icon('key',21)}</span><div class="grow stack-info"><strong>SFTP · 局域网</strong>
    <small>仅限私有 IPv4 客户端 · Ed25519 公钥</small></div>
    ${pill(!info.available?'组件离线':!enabled?'已关闭':demo()?'演示配置':info.running?'运行中':'待检查',info.running?'green':'gray')}</div>
    ${!info.available?hint('共享接口暂不可用，请检查专用服务账户和管理服务日志。仍可撤销已登记设备。','warning'):''}
    ${info.warning?hint(info.warning,'warning'):''}
    <dl class="kv"><dt>服务器</dt><dd class="selectable">${esc(host)} · 端口 ${info.port}</dd>
    <dt>SFTP 用户名</dt><dd class="selectable">${esc(info.username)}</dd>
    <dt>主机指纹</dt><dd class="selectable">${esc(info.fingerprint||(demo()?'演示环境不提供实际连接':'无法核对，请暂缓连接'))}</dd></dl>
    <p>在客户端选择 SFTP 协议，填写 NAS 局域网地址和上方用户名，使用设备私钥登录。首次连接前请核对主机指纹。普通用户无需开通终端账户。</p>
    <div class="toolbar">${admin()?(enabled?action('停用服务','stopSftp','stop','compact'):action('启用服务','startSftp','play','primary compact',info.available?'':'disabled')):''}
    ${admin()&&info.warning?action(enabled?'重新启用':'重新停用',enabled?'startSftp':'stopSftp','refresh','compact'):''}
    ${action('复制用户名','sftpUser','copy','compact')}</div></div>
    <div class="section-title"><div><h2>我的设备</h2><small>已登记 ${info.devices.length} 台 · 最多 8 台</small></div>
     ${action('添加公钥','addKey','plus','primary compact',info.available?'':'disabled')}</div>
    ${list?`<div class="card settings-list">${list}</div>`:hint('每台设备单独登记一把公钥，选择可见目录与有效期。停用服务会断开连接，保留已有授权。')}`
 }
 async function changeSFTP(act,b){
  let answer
  if(act==='addKey'){
   answer=await dialog('授权 SFTP 设备',
    field('设备名称','label','','text','required maxlength="40" placeholder="例如 · 书房电脑"')+
    field('设备公钥','publicKey','','text','required maxlength="512" spellcheck="false" placeholder="ssh-ed25519 AAAA…"')+
    pathField('共享目录','root',defaultDir())+
    `<div class="grid2">${select('访问上限','mode',modes,'read')+field('有效期（天）','days',30,'number','required min="1" max="365" step="1"')}</div>`+
    hint('只粘贴 .pub 文件中的一行公钥。请勿上传私钥。设备只能访问指定目录内账户已有权限的内容，不可覆盖、移动或删除文件。'),{
     ready:bindPaths,ok:'保存授权',submit:x=>api('sftp',{...x,action:'add',days:Number(x.days),publicKey:x.publicKey.trim()})
    })
  }else if(act==='removeKey'){
   const device=info.devices.find(d=>d.id===b.dataset.id)
   if(!device)return
   answer=await dialog('撤销设备公钥',hint(`将立即断开「${device.label}」的共享连接。已保存的文件不受影响。`,'warning'),{
    ok:'撤销授权',danger:true,submit:()=>api('sftp',{action:'revoke',id:device.id})})
  }else{
   const start=act==='startSftp'
   answer=await dialog(start?'启用 SFTP 文件共享':'停用 SFTP 文件共享',
     hint(start?'开放 TCP 2022 供局域网内已授权设备访问。请勿把此端口映射至公网。':'全部 SFTP 设备将断开，未完成的上传将取消。已登记公钥和管理用 SSH 不受影响。','warning'),{
      ok:start?'启用服务':'停用服务',danger:!start,submit:()=>api('sftp',{action:start?'enable':'disable'})})
  }
  if(answer){
   info=answer
   draw()
   notice(answer.warning||({startSftp:'已启用 SFTP',stopSftp:'已停用 SFTP',addKey:'设备公钥已保存',removeKey:'已撤销设备公钥'})[act],!!answer.warning)
  }
 }
 async function configure(){
  const users=policy.users.filter(u=>u.role!=='admin'&&!u.disabled)
  if(!users.length){notice('请先创建一个用户并授予媒体目录的浏览和读取权限');return openApp('policy',{tab:'users'})}
  if(!status.interfaces?.length)throw Error('未找到在线且支持组播的私有 IPv4 网卡')
  const g=status.share||{}
  const options=Object.fromEntries(status.interfaces.map(v=>[v.host,`${v.name} · ${v.host} · ${v.network}`]))
  const answer=await dialog('设置 DLNA 媒体库',
   select('监听网卡','host',options,g.host)+
   field('播放器 IPv4 地址（多台用逗号隔开）','clients',g.clients?.join(', ')||'','text','required placeholder="192.168.1.58, 192.168.1.59"')+
   select('访问身份','user',Object.fromEntries(users.map(u=>[u.name,u.name])),g.user)+
   pathField('只读共享目录','root',g.root||'')+
   hint('已授权设备可读取此身份能访问的所有子目录中的媒体文件。IP 可能被其他设备占用，传输不加密。','warning')+
   check('我已确认设备与局域网可信','review',false,'yes','required'),{
    ready:bindPaths,ok:'保存并启用',submit:x=>api('media',{revision:status.revision,share:{host:x.host,user:x.user,root:x.root,clients:x.clients.split(/[,\s，]+/).filter(Boolean)}})
   })
  if(answer){status=answer;draw();notice(answer.running?'媒体共享已启用':'媒体库配置已保存，请查看服务状态')}
 }
 async function actOn(act,b){
  if(act==='protocol')return load(b.dataset.tab)
  if(act==='reloadShare')return load()
  if(pending||warning)return
  if(Object.hasOwn(configs,tab))return changeGrant(act,b)
  if(act==='sftpUser')return copyText(info.username)
  if(['startSftp','stopSftp','addKey','removeKey'].includes(act))return changeSFTP(act,b)
  if(act==='policy')return openApp('policy',{tab:'users'})
  if(act==='configure')return configure()
  if(act==='disable'){
   const out=await dialog('停用 DLNA',hint('正在播放的设备会停止接收数据。原文件和文件权限保持不变。','warning'),{
    ok:'关闭共享',danger:true,submit:x=>api('media',{revision:status.revision,share:null})
   })
   if(out){status=out;draw();notice('已关闭媒体共享')}
  }
 }
 return {html,load,act:actOn}
}
