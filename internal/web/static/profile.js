import {prompts,$,api,admin,demo,state,action,tool,icon,hint,esc,pill,badge,field,select,check,date,notice} from './core.js'
import {avatar,setAvatar} from './icons.js'
const {dialog}=prompts('settings')

const kinds={mail:'邮件',bark:'Bark',ntfy:'ntfy',gotify:'Gotify'}
const labels={security:'登录与安全',app:'存储工具',file:'文件变更',storage:'存储与磁盘',update:'更新维护',service:'服务和虚拟机',network:'网络与中继',system:'系统事件'}
const call=(action,data={})=>api('notifications',{action,...data})
const codeField=()=>field('邮件验证码','code','','text','required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="6 位数字"')
export const sendCode=(purpose,mail)=>call('code',{purpose,mail})

export async function changeAvatar(){
 let url=''
 const clear=()=>{if(url)URL.revokeObjectURL(url);url=''}
 try{
  const done=await dialog('更换头像',`<div class="avatar-upload">
   <div class="avatar-preview">${avatar(82)}</div>
   <label class="btn">${icon('folder',16)}选择图片<input name="image" type="file" hidden accept="image/png,image/jpeg,image/gif"></label>
   <small>PNG、JPEG 或 GIF，最大 2 MiB。居中裁成正方形。</small>
   ${state.me.avatar?check('移除自定义头像','reset'):''}</div>`,{
    ok:'保存头像',ready:f=>{
     const input=f.elements.image
     input.onchange=()=>{
      clear()
      const file=input.files[0]
      if(!file)return
      if(file.size>2*1024*1024||!['image/png','image/jpeg','image/gif'].includes(file.type)){
       input.value='';notice('请选择 2 MiB 以内的 PNG、JPEG 或 GIF',true);return
      }
      if(f.elements.reset)f.elements.reset.checked=false
      $('.form-error',f).textContent=''
      const img=new Image()
      img.src=url=URL.createObjectURL(file)
      $('.avatar-preview',f).replaceChildren(img)
     }
    },submit:async x=>{
     if(x.reset){await api('avatar',undefined,{method:'DELETE'});return {active:false}}
     if(!x.image?.size)throw Error('请先选择图片')
     await api('avatar',x.image,{method:'PUT',raw:true})
     return {active:true}
    }})
  if(done){
   state.me.avatar=done.active
   setAvatar(done.active)
   $('#bar .profile').innerHTML=avatar(29)+icon('chevron',13)
   notice('头像已更新')
  }
 }finally{clear()}
}

export function notificationSettings(data){
 const {mail,channels}=data.profile,active=!!mail.email
 const entries=(channels||[]).map(c=>{
  const last=data.delivery[c.id],blocked=data.restricted?.[c.id]
  return `<div class="card stack delivery" data-id="${esc(c.id)}">
   <div class="line"><span class="mini-icon">${icon(c.kind==='mail'?'mail':'bell',18)}</span>
   <div class="grow stack-info"><strong>${esc(c.label)}</strong><small>${kinds[c.kind]} · ${blocked?'当前角色不可用':c.enabled?'已开启':'已暂停'}</small></div>
   <div class="toolbar">${action('测试','push-test','','compact',blocked?'disabled':'')}${tool('edit','编辑','push-edit')}${tool('trash','移除','push-delete')}</div></div>
   <div class="chips">${c.events.map(e=>badge(labels[e]||e,'gray')).join('')}</div>
   ${last?`<small>${date(last.at)} · ${last.success?'已送达':'投递失败'} · 第 ${last.attempt} 次尝试</small>`:''}
  </div>`
 }).join('')
 return `${demo()?hint('本机演示不会保存 SMTP 或推送凭据，也不会发送任何消息。'):''}
  <div class="card stack">
  <div class="line"><span class="mini-icon mint">${icon('mail',22)}</span>
   <div class="grow stack-info"><strong>${active?esc(mail.email):'验证收件邮箱'}</strong>
    <small>${active?esc(mail.host)+' · '+mail.port+' · '+esc(mail.mode.toUpperCase()):'使用自己的 SMTP 服务器发送验证码和通知'}</small></div>
    ${data.restricted?.mailbox?pill('当前角色不可用','orange'):active?pill('已验证'):''}</div>
   <div class="toolbar wrap">${action(active?'更换邮箱或服务器':'配置邮箱','push-mail','mail','compact',state.me.emailOTP?'disabled':'')}
   ${active?action('解除绑定','push-remove-mail','','compact red',state.me.emailOTP?'disabled':''):''}
   ${active&&!state.me.mfa?action('启用邮箱二步验证','enableMail','shield','compact'):''}</div>
   ${state.me.emailOTP?hint('更换发信服务器或邮箱前，请先在账户安全中停用邮箱二步验证。'):''}
  </div>
  <div class="space-between wrap"><h3>推送渠道</h3>${action('添加渠道','push-add','plus','primary compact')}</div>
  ${entries||hint('可同时添加邮件、Bark、ntfy 和 Gotify。每个渠道可单独选择事件。未添加时只显示站内通知。')}
  <small>推送不包含文件路径、文件内容或登录凭据。投递失败后最多自动重试两次。</small>`
}
async function mailbox(m){
 const result=await dialog('验证邮箱和 SMTP 服务器',
  field('收件邮箱','email',m.email,'email','required')+
  `<div class="form-grid">${field('SMTP 主机','host',m.host,'text','required placeholder="smtp.example.org"')}${field('端口','port',m.port||465,'number','required min="1" max="65535"')}
   ${select('连接方式','mode',{tls:'TLS 加密',starttls:'STARTTLS'},m.mode||'tls')}${field('发件邮箱','from',m.from,'email','required')}
   ${field('SMTP 用户名','user',m.user,'text','maxlength="254"')}${field('授权密码','secret','','password',m.email?'placeholder="服务器和身份不变可留空"':'placeholder="邮件服务商提供的授权码"')}</div>`+
  (admin()?check('允许连接内网邮件服务器','lan',m.lan):'')+
  hint('核验服务器证书后发送验证码。验证成功后才会保存邮箱和 SMTP 设置。'),{
   wide:true,ok:'发送验证码',ready:f=>{
    f.elements.mode.onchange=()=>{f.elements.port.value=f.elements.mode.value==='tls'?465:587}
    f.elements.email.onchange=()=>{for(const k of ['from','user'])if(!f.elements[k].value)f.elements[k].value=f.elements.email.value}
   },submit:x=>sendCode('verify',{...x,port:Number(x.port),lan:!!x.lan,host:x.host.trim().toLowerCase()})
  })
 if(!result)return
 return dialog('验证收件邮箱',hint('请输入新邮箱收到的验证码，10 分钟内有效。')+codeField(),{
   ok:'验证并保存',submit:x=>call('verify',{challenge:result.challenge,code:x.code})
 })
}

async function editChannel(c={},hasMail=false){
 const kind=c.kind||(hasMail?'mail':'bark'),events=c.events||(admin()?['storage','security','update']:['security','file'])
 const options=Object.entries(labels).filter(([e])=>admin()||['security','file'].includes(e))
 const body=`<div class="form-grid">${select('渠道类型','kind',kinds,kind,c.id?'disabled':'')}${field('名称','label',c.label||'','text','required maxlength="32" placeholder="我的手机"')}</div>
  <div class="push-service stack"></div>
  <strong>订阅事件</strong>
  <div class="os-options">${options.map(([e,t])=>check(t,'events',events.includes(e),e)).join('')}</div>
  ${check('开启推送','enabled',c.enabled!==false)}`
 return dialog(c.id?'编辑推送渠道':'添加推送渠道',body,{wide:true,ok:'保存渠道',ready:f=>{
  function render(){
   const k=f.elements.kind.value
   $('.push-service',f).innerHTML=k==='mail'?hint(hasMail?'将发送到本账户已验证的邮箱。':'请先配置并验证邮箱。'):
     field('HTTPS 服务根地址','url',c.url||(k==='bark'?'https://api.day.app':k==='ntfy'?'https://ntfy.sh':''),'url','required placeholder="https://push.example.org"')+
     (k==='ntfy'?field('主题','topic','','password',c.id?'placeholder="留空保留原主题"':'required placeholder="建议使用不易猜测的私有主题"'):'')+
     field(({ntfy:'访问令牌（可选）',bark:'Device Key',gotify:'应用令牌'})[k],'token','','password',c.id?'placeholder="地址不变时留空保留原令牌"':k==='ntfy'?'':'required')+
     (admin()?check('允许连接内网推送服务器','lan',c.lan):'')+
     (k==='ntfy'?hint('公共主题可能被他人订阅。请优先使用有访问控制的服务。','warning'):'')
  }
  f.elements.kind.onchange=render;render()
 },submit:(x,all)=>{
   const k=x.kind||kind
   if(k==='mail'&&!hasMail)throw Error('请先验证邮箱')
   return call('save',{channel:{id:c.id,kind:k,label:x.label.trim(),url:x.url?.trim(),topic:x.topic,token:x.token,lan:!!x.lan,enabled:!!x.enabled,events:all.getAll('events')}})
 }})
}

export async function pushAction(act,b,data){
 const {mail,channels}=data.profile,id=b.closest('[data-id]')?.dataset.id
 const current=channels?.find(c=>c.id===id)
 switch(act){
 case 'push-mail':return mailbox(mail)
 case 'push-remove-mail':return dialog('解除绑定',hint('会同时移除所有邮件推送渠道。','warning'),{ok:'解除绑定',danger:true,submit:()=>call('remove-mail')})
 case 'push-add':return editChannel({},!!mail.email&&!data.restricted?.mailbox)
 case 'push-edit':return editChannel(current,!!mail.email&&!data.restricted?.mailbox)
 case 'push-delete':return dialog('移除推送渠道',hint('确认移除「'+current.label+'」？'),{danger:true,ok:'移除',submit:()=>call('delete',{id})})
 case 'push-test':
  b.disabled=true
  try{await call('test',{id});notice('测试通知已发送');return true}finally{b.disabled=false}
 }
}
