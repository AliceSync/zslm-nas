import {state,admin,demo,api,icon,esc,action,tool,pill,hint,dialog,openApp,notice,field,select,check,copyText} from './core.js'
import {pathField,bindPaths} from './files.js'

export async function shares(w){
 let status,policy
 function draw(){
  const g=status?.share,me=state.me
  w.html(`<div class="page">
   <div class="section-title"><div><h2>文件共享</h2><small>管理网络文件访问和媒体播放设备</small></div>${tool('refresh','读取状态','reload')}</div>
   <div class="card stack">
    <div class="line"><span class="mini-icon">${icon('folders',21)}</span>
     <div class="grow stack-info"><strong>WebDAV</strong><small>HTTPS · ${esc(me.user)} · ${(me.devices||[]).filter(v=>v.active).length} 台已授权设备</small></div>
     ${pill(me.dav?'已授权':'未授权',me.dav?'green':'gray')}</div>
    <div class="mono-note">${esc(location.origin)}/dav/</div>
    <p>为每台设备创建独立令牌，可设置共享目录、有效期、只读、仅投递或沿用账户权限。不要在客户端使用网页登录密码。</p>
    <div class="toolbar">${action('管理我的设备','devices','key','primary compact')+action('复制地址','url','copy','compact')}</div>
   </div>
   ${admin()?`<div class="card stack">
    <div class="line"><span class="mini-icon mint">${icon('video',22)}</span>
     <div class="grow stack-info"><strong>DLNA 媒体库</strong><small>电视、音响和局域网播放器 · 只读</small></div>
     ${pill(!g?'未启用':status.running?'已启用':demo()?'演示配置':'未就绪',status.running?'green':'gray')}</div>
    ${g?`<dl class="kv"><dt>媒体目录</dt><dd>${esc(g.root)}</dd><dt>访问身份</dt><dd>${esc(g.user)}</dd><dt>允许的播放器</dt><dd>${esc(g.clients.join('、'))}</dd><dt>设备描述</dt><dd class="selectable">http://${esc(g.host)}:8200/device.xml</dd><dt>SSDP 发现</dt><dd>${status.discovery?'运行中':'未运行'}</dd></dl>`:''}
    ${status.warning?hint(status.warning,'warning'):''}
    <p>只共享选择的媒体目录。客户端需支持相应音视频编码，服务端不转码。局域网内可见服务广播，只有名单中的播放器可以浏览和播放。</p>
    <div class="toolbar">${action(g?'调整媒体库':'设置媒体库','configure','settings','primary compact')+action('管理账户与权限','policy','users','compact')+(g?action('关闭共享','disable','stop','compact'):'')}</div>
   </div>${hint('DLNA 使用明文 HTTP，IP 地址不能证明设备身份。请仅在可信且隔离的局域网使用，给播放器保留固定地址。切勿把 TCP 8200 或 UDP 1900 转发到公网。','warning')}`:''}
  </div>`)
 }
 async function load(){
  if(admin())[status,policy]=await Promise.all([api('media'),api('policy')])
  state.me=await api('session')
  draw()
 }
 async function configure(){
  const users=policy.users.filter(u=>u.role!=='admin'&&!u.disabled)
  if(!users.length){notice('请先创建一个成员或观察员并授予媒体目录的浏览和读取权限');return openApp('policy',{tab:'users'})}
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
    ready:bindPaths,pass:true,ok:'保存并启用',submit:x=>api('media',{revision:status.revision,password:x.password,share:{host:x.host,user:x.user,root:x.root,clients:x.clients.split(/[,\s，]+/).filter(Boolean)}})
   })
  if(answer){status=answer;draw();notice(answer.running?'媒体共享已启用':'媒体库配置已保存，请查看服务状态')}
 }
 w.act=async act=>{
  if(act==='devices')return openApp('settings',{tab:'dav'})
  if(act==='url')return copyText(location.origin+'/dav/')
  if(act==='policy')return openApp('policy',{tab:'users'})
  if(act==='configure')return configure()
  if(act==='disable'){
   const out=await dialog('停用 DLNA',hint('正在播放的设备会停止接收数据。原文件和文件权限保持不变。','warning'),{
    pass:true,ok:'关闭共享',danger:true,submit:x=>api('media',{revision:status.revision,password:x.password,share:null})
   })
   if(out){status=out;draw();notice('已关闭媒体共享')}
  }
 }
 w.refresh=load
 await load()
}
