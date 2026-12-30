import {$,api,action,field,check,esc,copyText,tool,icon,hint,pill,state,demo,openApp,notice} from './core.js'

import {sendCode} from './profile.js'
const stamp=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'—'
const localTime=t=>{if(!t)return '';const d=new Date(t*1000);return new Date(+d-d.getTimezoneOffset()*60000).toISOString().slice(0,16)}
const states={off:'已停用',connecting:'正在连接',pending:'等待管理员审批',confirm:'待确认访问入口',online:'在线',blocked:'需要处理',retry:'等待重连'}
const line=(k,v,copy='')=>`<div class="net-row"><span>${esc(k)}</span><strong class="selectable">${esc(v||'—')}</strong>${copy?tool('copy','复制'+k,'copy',`data-value="${esc(copy)}"`):''}</div>`
const otp=()=>state.me.mfa?field(state.me.emailOTP?'邮件验证码':'动态口令','otp','','text','inputmode="numeric" maxlength="6" pattern="[0-9]{6}" required'):''
const labels={bind:'连接服务端',stage:'预存备用凭据',switch:'切换凭据',start:'重新连接',stop:'暂停连接',forget:'解除绑定',authorize:'确认访问入口'}
const area=(label,name)=>`<label class="field"><span>${label}</span><textarea spellcheck="false" autocomplete="off" name="${name}" rows="4" maxlength="44000"></textarea></label>`

export function relayPane(w,refresh){
 const {dialog}=w
 if(demo()||state.me.remote){
   return {load:async()=>{},act:async()=>{},html:()=>`<div class="relay-banner"><h2>远程访问</h2><p>通过自建中继连接你的 NAS</p></div>
   ${hint(demo()?'演示环境不保存凭据或建立外部连接。请在安装后的 NAS 上绑定设备。':'请从本地管理地址修改远程访问设置。')}
   <div class="card stack"><h2>连接步骤</h2><p>1　服务端管理员添加设备，生成客户端 ID 和 Token。</p><p>2　在 NAS 核对服务端地址和证书，申请绑定。</p><p>3　服务端批准设备指纹后，在 NAS 确认外部入口。</p></div>`}
 }
 let data,revision=0,warning=''
 const html=()=>{
   if(warning)return hint(warning,'warning')
   if(!data)return hint('正在读取连接状态…')
   const d=data.link,ready=d.state==='online'&&data.active
   const features=[data.features.ssh?'Web SSH':'',data.features.vnc?'虚拟机控制台':'',data.features.dav?'WebDAV':''].filter(Boolean)
   let text=`
    <div class="relay-banner">
     <div class="line">${icon('cloud',23)}<h2>自建中继</h2>${pill(states[d.state]||'未知',ready?'green':d.state==='blocked'?'red':'blue')}</div>
     <p>${esc(d.detail||'连接自己的 作死Nas Server，从外部访问这台 NAS。')}</p>
     <div class="line wrap">${action(d.id?'连接设置':'绑定设备','bind','key','primary')}
     ${d.id?(d.enabled?action('暂停','stop','stop'):action('连接','start','play')):''}
     ${d.id&&d.enabled&&!ready?action('重新连接','start','refresh'):''}
     ${state.me.managed?action('网络设置','network','network'):''}</div>
    </div>`
   if(data.warning)text+=hint(data.warning,'warning')
   if(!d.id){
     text+=`<div class="card stack"><h2>开始使用</h2><p>在自建服务端添加设备，复制客户端 ID 和 Token。首次连接请核对设备公钥指纹。</p>${line('设备公钥 SHA-256',d.deviceKey,d.deviceKey)}</div>${hint('远程访问仍需登录 NAS。不会开放 SSH、SMB 等主机端口。')}`
   }else{
     if(d.state==='pending')text+=hint('请在服务端核对下方设备公钥指纹，批准后自动重试。')
     if(d.address&&d.enabled){
       text+=`<div class="card stack"><div class="space-between wrap"><h2>访问入口</h2><div class="line wrap">${data.authorized&&data.fingerprint?'<a class="button compact" download href="/api/remote?view=certificate">下载公钥证书</a>':''}${action(data.authorized?'证书与功能':'核对并开放','authorize','shield',data.authorized?'compact':'primary')}</div></div>
         ${line('设备地址',data.url,data.url)}${line('访问 ID',d.access,d.access)}
         ${data.authorized?line('远程功能',features.length?'网页桌面 · '+features.join(' · '):'网页桌面')+line('浏览器证书 SHA-256',data.fingerprint||'证书需更换',data.fingerprint)+line('证书到期',stamp(data.expires)):hint('先核对上方地址，再为浏览器入口配置专属证书。','warning')}
       </div>`
     }
     text+=`<details class="card identity" ${ready?'data-ready':''} ${!ready||w.body.querySelector('details.identity[data-ready]')?.open?'open':''}><summary>设备身份与凭据</summary><div class="stack">${line('服务端',d.server)}${line('客户端 ID',d.id,d.id)}${line('设备公钥 SHA-256',d.deviceKey,d.deviceKey)}
      ${line('服务端证书',d.pin||'系统信任库',d.pin)}${d.next?line('下一枚指纹',d.next)+line('旧指纹截止',stamp(d.until)):''}
      ${line('当前 Token 编号',d.tokenId)}${d.standby?line('备用编号',d.standby):''}
      <div class="line wrap">${action('预存备用 Token','stage','key')}${d.standby?action('切换到备用','switch','refresh'):''}${action('解除绑定','forget','trash','danger')}</div>
      </div></details>`
   }
   return text
 }
 const load=async()=>{
  if(demo()||state.me.remote)return
  const r=++revision
  try{
   const next=await api('remote',undefined,{background:true})
   if(r!==revision||w.closed)return
   if(!warning&&JSON.stringify(data)===JSON.stringify(next))return
   data=next;warning='';refresh()
  }catch(e){if(r===revision&&!w.closed){warning=e.message;refresh()}}
 }
 const act=async(op,b)=>{
   if(op==='network')return openApp('system',{tab:'proxy'})
   if(op==='copy')return copyText(b.dataset.value)
   if(!data||!Object.hasOwn(labels,op))return
   const d=data.link
   let body=''
   if(op==='bind'){
     body=field('服务端域名或 IP，可含端口','server',d.server,'text',d.id?'readonly':'required placeholder="cloud.example.net"')+
      field('客户端 ID','id',d.id,'text',d.id?'readonly':'required placeholder="cn_…"')+
      field(d.id?'替换 Token（留空保留当前凭据）':'Token','token','','password',d.id?'':'required')+
      field('服务端 SHA-256 指纹','pin',d.pin,'text','placeholder="使用自签名证书时必填"')+
      hint('通过服务端本机的 info 命令核对完整指纹。留空时仅信任系统证书库。')+
      `<details><summary>计划换证</summary><div class="stack">${field('下一枚证书指纹','next',d.next)}${field('新指纹生效','from',localTime(d.switch),'datetime-local')}${field('旧指纹截止','until',localTime(d.until),'datetime-local')}</div></details>`
   }
   if(op==='stage')body=field('备用 Token','token','','password','placeholder="留空清除预存凭据"')+hint('预存不会发起连接。先在服务端启用新 Token，再在此切换。')
   if(op==='switch')body=hint('请确认服务端已启用 '+d.standby+'。连接将中断，旧 Token 不再保留。','warning')
   if(op==='stop')body=hint('所有远程连接将断开。本地访问和系统任务不受影响。')
   if(op==='start')body=hint('只尝试当前 Token。重新连接会结束现有远程会话。')
   if(op==='forget')body=hint('将清除本机设备密钥、Token 和入口证书。请同时在服务端解除设备绑定。','warning')
   if(op==='authorize'){
      body=line('请核对外部地址',data.url)+check('我已核对设备地址','approve',false,'yes','required')+
       hint('仅开放网页登录入口。Web SSH、虚拟机控制台和 WebDAV 可单独授权。')+
       `<div class="os-options">${check('Web SSH','ssh',data.features.ssh)}${check('虚拟机控制台','vnc',data.features.vnc)}${check('WebDAV','dav',data.features.dav)}</div>`+
       `<details><summary>导入独立 HTTPS 证书</summary><div class="stack">${area('PEM 证书链','cert')}${area('未加密 PEM 私钥','key')}</div></details>`+
       (data.authorized?check('重新生成自签名证书（旧指纹失效）','generate'):'')+
       hint('没有已保存或导入的证书时，将在本机生成自签名证书。外部浏览器也需独立信任它。')
   }
   const proof=state.me.emailOTP?await sendCode('relay'):null
   const result=await dialog(labels[op],body+otp(),{wide:op==='authorize'||op==='bind',danger:['forget','stop','switch'].includes(op),ok:'确认',submit:x=>{
     const cmd={action:op}
     if(op==='bind')Object.assign(cmd,{server:x.server.trim(),id:x.id.trim(),token:x.token.trim(),pin:x.pin.trim(),next:x.next.trim(),switch:x.from?Math.floor(Date.parse(x.from)/1000):0,until:x.until?Math.floor(Date.parse(x.until)/1000):0})
     if(op==='stage')cmd.token=x.token.trim()
     const input={command:cmd,challenge:proof?.challenge,otp:x.otp}
     if(op==='authorize'){
       if(!!x.cert!==!!x.key)throw Error('请同时填写证书链和私钥')
       Object.assign(input,{features:{ssh:!!x.ssh,vnc:!!x.vnc,dav:!!x.dav},address:d.address,cert:x.cert,key:x.key,generate:!!x.generate})
     }
     return api('remote',input)
   }})
   if(result){revision++;data=result;warning='';refresh();notice('已更新远程访问设置')}
 }
 return {html,load,act,tick:()=>data?.link.enabled?load():undefined}
}
