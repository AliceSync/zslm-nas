import {state,admin,demo,api,icon,esc,action,tool,pill,hint,dialog,openApp,notice,field,select,check,copyText,defaultDir,date,loading} from './core.js'
import {pathField,bindPaths} from './files.js'

export async function shares(w,params={}){
 const modes={read:'只读',add:'读取与新建'}
 const labels={webdav:'WebDAV'}
 if(state.me.managed&&!state.me.remote)labels.sftp='SFTP'
 if(admin())labels.dlna='DLNA 媒体库'
 let tab=Object.hasOwn(labels,params.tab)?params.tab:'webdav',status,policy,info,seq=0
 function draw(body){
  const nav=Object.entries(labels).map(([id,label])=>`<button data-act="tab" data-tab="${id}" class="${tab===id?'active':''}">${label}</button>`).join('')
  w.html(`<div class="page"><nav class="tabs">${nav}</nav>
   <div class="section-title"><div><h2>文件共享</h2><small>管理网络文件访问和媒体播放设备</small></div>${tool('refresh','读取状态','reload')}</div>
   ${body??(tab==='dlna'?media():tab==='sftp'?files():dav())}</div>`)
 }
 async function load(){
  const id=++seq
  draw(loading())
  try{
   const result=await (tab==='dlna'?Promise.all([api('media'),api('policy')]):api(tab==='sftp'?'sftp':'session'))
   if(id!==seq||w.closed)return
   if(tab==='dlna')[status,policy]=result
   else if(tab==='sftp')info=result
   else state.me=result
   draw()
  }catch(e){
   if(id===seq)draw(hint(e.message||'读取状态失败，请稍后重试。','warning'))
  }
 }
 w.navigate=async p=>{
  tab=Object.hasOwn(labels,p.tab)?p.tab:'webdav'
  await load()
 }
 function dav(){
  const me=state.me
  return `<div class="card stack">
    <div class="line"><span class="mini-icon">${icon('folders',21)}</span>
     <div class="grow stack-info"><strong>WebDAV</strong><small>HTTPS · ${esc(me.user)} · ${(me.devices||[]).filter(v=>v.active).length} 台已授权设备</small></div>
     ${pill(me.dav?'已授权':'未授权',me.dav?'green':'gray')}</div>
    <div class="mono-note">${esc(location.origin)}/dav/</div>
    <p>为每台设备创建独立令牌，可设置共享目录、有效期、只读、仅投递或沿用账户权限。不要在客户端使用网页登录密码。</p>
    <div class="toolbar">${action('管理我的设备','devices','key','primary compact')+action('复制地址','url','copy','compact')}</div>
   </div>`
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
 w.act=async (act,b)=>{
  if(act==='tab')return w.navigate({tab:b.dataset.tab})
  if(act==='sftpUser')return copyText(info.username)
  if(['startSftp','stopSftp','addKey','removeKey'].includes(act))return changeSFTP(act,b)
  if(act==='devices')return openApp('settings',{tab:'dav'})
  if(act==='url')return copyText(location.origin+'/dav/')
  if(act==='policy')return openApp('policy',{tab:'users'})
  if(act==='configure')return configure()
  if(act==='disable'){
   const out=await dialog('停用 DLNA',hint('正在播放的设备会停止接收数据。原文件和文件权限保持不变。','warning'),{
    ok:'关闭共享',danger:true,submit:x=>api('media',{revision:status.revision,share:null})
   })
   if(out){status=out;draw();notice('已关闭媒体共享')}
  }
 }
 w.refresh=load
 await load()
}
