'use strict'
const find=(s,root=document)=>root.querySelector(s)
const main=find('#app'),modal=find('#modal'),notice=find('#notice')
let data={},page='devices',seq=0,flashTimer
const esc=v=>String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;')
const authQR=path=>path?`<svg class="otp-qr" viewBox="0 0 53 53" role="img" aria-label="身份验证器绑定二维码"><rect width="53" height="53" fill="white"/><path fill="black" d="${esc(path)}"/></svg>`:''
const paths={
 devices:'M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2ZM8 7v10M12 7v10m5-10v1m0 8v1',
 security:'M12 2 3.5 5.5V12c0 4 4 8 8.5 10 4.5-2 8.5-6 8.5-10V5.5L12 2ZM8 12l3 3 5-6',
 audit:'M5 3h14v18H5zM9 8h6m-6 4h6m-6 4h3',
 copy:'M8 8h12v13H8zM16 4H4v13',
 add:'M12 5v14M5 12h14',close:'M6 6l12 12M6 18 18 6',
 reload:'M21 11a9 9 0 1 0-2 7M21 4v7h-7',
 cloud:'M7 18a5 5 0 0 1-1-10 6.5 6.5 0 0 1 12 1 4.5 4.5 0 0 1-.5 9H7Z',
 logout:'M10 4H4v16h6M10 12h11m-5-5 5 5-5 5'
}
const icon=k=>`<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[k]}"/></svg>`
const brand=`<div class="brand"><img src="/logo.svg" width="41" height="41" alt=""><div>作死Nas<span> ZSLM · SERVER</span></div></div>`
const btn=(op,title,style='',key='',args='')=>`<button type="button" class="${style}" data-op="${op}" ${args}>${key?icon(key):''}${title}</button>`
const copy=v=>btn('copy','','iconbtn','copy',`aria-label="复制" data-value="${esc(v)}"`)
const field=(label,name,value='',type='text',attr='')=>`<label>${label}<input type="${type}" name="${name}" value="${esc(value)}" ${attr}></label>`
const pass=field('管理员密码','password','','password','required maxlength="256" autocomplete="current-password"')
const otp=(name='code',label='动态口令',must=true)=>field(label,name,'','text',`${must?'required':''} inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" placeholder="六位数字"`)
const when=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'长期'
const size=n=>{let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i&&n<100?1:0)+' '+['B','KiB','MiB','GiB','TiB'][i]}
const pill=(text,kind='')=>`<span class="pill ${kind}">${esc(text)}</span>`
const box=(title,value,canCopy=true)=>`<div class="box"><div class="row between"><small>${title}</small>${canCopy?copy(value):''}</div><code>${esc(value)}</code></div>`
const entries=rows=>`<dl>${rows.map(([k,v])=>`<dt>${k}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`
function flash(text){
 clearTimeout(flashTimer);notice.textContent=text;notice.hidden=false
 flashTimer=setTimeout(()=>{notice.hidden=true},3500)
}
async function request(payload,background=false){
 const headers={'X-ZSLM-NAS':'1'}
 if(data.csrf)headers['X-CSRF-Token']=data.csrf
 if(background)headers['X-Background']='1'
 if(payload)headers['Content-Type']='application/json'
 const r=await fetch('/api',{method:payload?'POST':'GET',headers,cache:'no-store',redirect:'error',body:payload?JSON.stringify(payload):undefined})
 const response=await r.json().catch(()=>({error:'请求未通过来源或权限检查'}))
 if(!r.ok){
   if(r.status===401){data={};closeModal();await load()}
   throw Error(response.error||'操作未完成')
 }
 return response
}
function closeModal(){modal.close();modal.replaceChildren()}
function attach(form,worker){
 form.onsubmit=async e=>{
   e.preventDefault()
   const values=Object.fromEntries(new FormData(form)),error=find('.error',form),save=find('[type="submit"]',form)
   error.textContent='';save.disabled=true
   try{await worker(values)}
   catch(err){error.textContent=err.message||'操作未完成'}
   finally{save.disabled=false}
 }
}
function login(){
 closeModal()
 const setup=!!data.setup
 document.body.className='sky'
 main.innerHTML=`<section class="gate">${brand}<h1>${setup?'设置中继管理员':'登录中继后台'}</h1>
 <p>${setup?'用身份验证器扫码或手动输入密钥，再填写动态口令。请勿分享二维码或密钥。':'管理设备授权、连接和安全设置。'}</p>
 <form>
 ${setup?authQR(data.qr)+box('身份验证器密钥',data.secret):''}
 ${field('管理员账号','name','','text','required autocomplete="username" maxlength="64"')}
 ${setup?field('设置密码','password','','password','required minlength="12" maxlength="256" autocomplete="new-password" placeholder="至少 12 个字符"'):pass}
 ${otp()}
 <div class="error" role="alert"></div><button type="submit" class="primary full">${setup?'创建管理员':'登录'}</button>
 </form></section>`
 attach(find('form',main),async v=>{await request({...v,action:setup?'setup':'login'});await load()})
}
const pages={devices:'设备管理',security:'安全设置',audit:'审计日志'}
function draw(){
 if(!data.account){login();return}
 document.body.className=''
 const existing=find('.shell',main)
 if(!existing||existing.dataset.user!==data.account){
   main.innerHTML=`<div class="shell" data-user="${esc(data.account)}"><aside>${brand}
    <nav class="nav" aria-label="中继管理">${Object.entries(pages).map(([id,title])=>btn(id,title,'',id)).join('')}</nav>
    <div class="bottom"><div class="row"><span class="avatar">${esc([...data.account][0].toUpperCase())}</span><div class="grow"><b>${esc(data.account)}</b><br><small>服务端管理员</small></div></div>
    ${btn('logout','退出登录','flat','logout')}</div>
    </aside><main></main></div>`
 }
 for(const n of main.querySelectorAll('nav button')){
   n.classList.toggle('selected',n.dataset.op===page)
   if(n.dataset.op===page)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current')
 }
 const header=`<header class="heading row between"><div><h1>${pages[page]}</h1><p>${esc(data.server)} · Server ${esc(data.version)}</p></div>
  <div class="row">${btn('refresh','刷新','','reload')}${page==='devices'?btn('create','添加设备','primary','add'):''}</div></header>`
 const view=find('.shell main',main)
 // Keep the toolbar and keyboard focus stable as device traffic changes.
 if(view.toolbar!==header){
   view.innerHTML=header+'<div class="page-content"></div>'
   view.toolbar=header
   view.markup=null
 }
 const content=(data.stopped?'<p class="error">授权库异常，转发已停用。请在服务器检查存储。</p>':'')+({devices,security,audit})[page]()
 if(view.markup!==content){
   const region=find('.page-content',view)
   const focused=region.contains(document.activeElement)?document.activeElement:null
   const row=focused?.closest('[data-id]')?.dataset.id
   const op=focused?.dataset.op
   region.innerHTML=content
   view.markup=content
   if(op){
     const target=[...region.querySelectorAll('button[data-op]')].find(b=>b.dataset.op===op&&b.closest('[data-id]')?.dataset.id===row)
     target?.focus({preventScroll:true})
   }
 }
}
function devices(){
 const list=data.devices,up=list.filter(d=>d.online)
 const stats=[['在线设备',up.length+' / '+list.length],['活动连接',up.reduce((n,d)=>n+d.active,0)],['本次转发',size(up.reduce((n,d)=>n+d.rx+d.tx,0))]]
 return `<section class="hero"><h2>${icon('cloud')} 作死Nas中继</h2>
 <div class="stats">${stats.map(([k,v])=>`<div class="stat"><small>${k}</small><strong>${v}</strong></div>`).join('')}</div>
 <p>TLS 1.3 · X25519MLKEM768 · HTTP/2</p></section>
 <div class="row between section-head"><h2>我的设备</h2>${btn('pin','服务端指纹','flat','security')}</div>
 ${list.length?`<div class="grid">${list.map(deviceCard).join('')}</div>`:`<div class="empty card"><h2>连接第一台 NAS</h2><p>生成客户端 ID 和 Token 后，在 NAS 的远程访问中绑定。</p>${btn('create','添加设备','primary','add')}</div>`}`
}
const status=d=>d.disabled?pill('已暂停'):d.pending?pill('待审批','warn'):d.online?pill('在线','good'):!d.current?pill('无有效凭据','warn'):d.bound?pill('离线'):pill('待绑定','warn')
function deviceCard(d){
 const used=d.tokens.length
 return `<section class="card stack device ${d.online?'':'off'}" data-id="${esc(d.id)}">
  <div class="row"><span class="disk">${icon('devices')}</span><div class="grow"><h2>${esc(d.name)}</h2><small>${d.online?esc(when(d.since))+' 连接':d.bound?'设备密钥已绑定':'等待设备连接'}</small></div>${status(d)}</div>
  <div class="row devline"><small>访问 ID</small><code class="grow">${esc(d.access)}</code>${copy(d.access)}</div>
  <div class="metric"><span>活动连接 <b>${d.active} / ${d.streams}</b></span><span>已转发 <b>${size(d.rx+d.tx)}</b></span></div>
  <div class="foot"><div class="row"><span class="keys" aria-hidden="true">${Array.from({length:4},(_,i)=>`<i class="${i===0&&d.current?'live':i<used?'used':''}"></i>`).join('')}</span>Token ${used}/4</div>
  ${btn('detail',d.pending?'核对设备指纹':'管理设备',d.pending?'primary compact':'compact')}</div>
 </section>`
}
function security(){
 return `<div class="stack">
 <section class="card stack"><h2>管理员账户</h2>${entries([['账户',data.account],['当前地址',data.ip],['允许来源',(data.allow||[]).join('、')||'所有可访问此监听地址的来源'],['双因素认证','已启用']])}
 <div class="row">${btn('account','修改账户与来源')+btn('mfa-start','更换身份验证器')}</div></section>
 <section class="card stack"><h2>隧道证书</h2>${box('SHA-256 指纹',data.pin)}
 ${entries([['到期时间',when(data.expires)],['设备域名','*.'+data.zone],['密钥交换',data.keyExchange]])}</section>
 <section class="card stack"><h2>管理会话</h2>${data.sessions.map(s=>`<div class="row between"><div>${esc(s.ip)}<br><small>${esc(when(s.since))}</small></div>
 ${s.self?pill('当前会话','good'):btn('session','撤销','danger compact','',`data-ref="${s.reference}"`)}</div>`).join('')}</section></div>`
}
const events={create:'添加设备',issue:'签发凭据',revoke:'吊销凭据',rotate:'切换凭据',pause:'暂停设备',resume:'恢复设备',disconnect:'断开连接',approve:'批准绑定',reject:'拒绝绑定',unbind:'解除绑定',delete:'删除设备',limits:'更改设备设置',login:'登录成功','login-denied':'登录失败','confirm-denied':'复核失败','verify-denied':'动态口令校验失败','change-denied':'授权变更被拒绝',setup:'创建管理员',account:'更新账户',verify:'二次验证',session:'撤销会话',restore:'恢复清单',recovered:'中断恢复',reset:'重置管理员','mfa-set':'更换身份验证器'}
function audit(){
 return `<section class="card"><h2>最近的管理操作</h2>${[...(data.events||[])].reverse().map(e=>{
 const device=data.devices.find(d=>d.id===e.device)
 return `<div class="entry"><span>${esc(when(e.time))}<br><small>${esc(e.actor||(e.ip==='local'?'服务器本机':'未登录'))}</small></span><div><b>${esc(events[e.action]||e.action)}</b><br><small>${esc(e.ip)}</small></div><div>${esc(device?.name||e.device||'管理后台')}${e.token?`<br><span class="mono">${esc(e.token)}</span>`:''}</div></div>`
 }).join('')}</section>`
}
function popup(title,content){
 modal.innerHTML=`<div class="heading row between"><h2 id="dialogTitle" class="grow">${esc(title)}</h2>${btn('close','','iconbtn','close','aria-label="关闭"')}</div>${content}`
 if(!modal.open)modal.showModal()
 modal.scrollTop=0
}
modal.oncancel=e=>{e.preventDefault();closeModal()}
function detail(d){
 const key=d.pending||d.bound
 const streamText=d.rate?d.rate+' KiB/s':'不限速'
 popup(d.name,`<div class="stack" data-id="${d.id}">
  <div class="row between">${status(d)}<small>最多 ${d.streams} 路 · ${streamText}</small></div>
  ${d.pending?`<div class="box warn stack"><p>仅批准指纹与 NAS 显示完全相同的设备。</p><code>${esc(key)}</code>
    <div class="row">${btn('approve','指纹一致，批准','primary')+btn('reject','拒绝并吊销','danger')}</div></div>`:''}
  ${box('客户端 ID',d.id)}${box('访问地址',d.url)}
  ${d.bound?box('已绑定的设备公钥 SHA-256',d.bound):''}
  <div class="row between"><h3>Token · ${d.tokens.length}/4</h3>${btn('issue','签发 Token','compact','add',d.tokens.length>=4?'disabled':'')}</div>
  ${d.tokens.map(t=>`<div class="row between" data-token="${t.id}">
    <div><div class="row"><code>${esc(t.id)}</code>${t.id===d.current?pill('当前','good'):pill('备用')}</div><small>${t.until?'到期 '+esc(when(t.until)):'长期有效'}</small></div>
    <div class="row">${t.id===d.current?'':btn('rotate','启用','compact')}${btn('revoke','吊销','danger compact')}</div></div>`).join('')||'<p>未保留凭据，请签发后启用。</p>'}
  <div class="rule"></div>
  <div class="row">${btn('limits','名称与限额','compact')+btn(d.disabled?'resume':'pause',d.disabled?'恢复':'暂停','compact')+(d.online?btn('disconnect','断开','compact'):'')+btn('unbind','解绑','danger compact')+btn('delete','删除','danger compact')}</div>
 </div>`)
}
function issued(r){
 popup('保存设备凭据',`<div class="stack"><p class="box warn">Token 仅显示一次。请在可信的本地 NAS 页面填写。</p>
 ${box('服务端地址',data.server)}${box('客户端 ID',r.id)}${box('Token',r.token)}${box('服务端 SHA-256 指纹',data.pin)}
 ${btn('close','我已保存','primary')}</div>`)
}
const warnings={
 rotate:'启用此凭据将吊销原凭据并断开旧隧道。请先在 NAS 预存新 Token。',
 revoke:'吊销后无法恢复。如果这是当前 Token，所有远程传输都会中断。',
 pause:'暂停设备将立即关闭隧道。恢复后需由 NAS 重新连接。',
 disconnect:'立即断开远程连接。凭据仍然有效，NAS 可以自动重连。',
 unbind:'解除设备公钥绑定并吊销所有 Token。下次连接需要重新批准。',
 delete:'将断开设备并删除全部授权。此访问 ID 不会分配给新设备。',
 reject:'拒绝当前申请，同时吊销可能已泄露的当前 Token。',
 limits:'修改速率或并发数会重建隧道。0 KiB/s 表示不限速。',
 account:'保存后所有管理会话都将退出。允许来源留空表示不限制。'
}
function mutate(op,d,extra={}){
 let fields=''
 if(op==='create')fields=field('设备名称','name','','text','required maxlength="48" placeholder="例如 家里的 NAS"')+field('独立访问 IP（可选）','address','','text','placeholder="使用设备域名时留空"')+'<small>仅当本服务器独占每台设备的访问 IP 时填写。</small>'
 if(['issue','create'].includes(op))fields+=field('有效天数，0 表示长期','days',90,'number','required min="0" max="3650"')
 if(op==='limits')fields=field('设备名称','name',d.name,'text','required maxlength="48"')+field('并发连接上限','streams',d.streams,'number','required min="1" max="32"')+field('双向总速率上限（KiB/s）','rate',d.rate,'number','required min="0" max="1048576"')
 if(op==='account')fields=field('管理账号','name',data.account,'text','required maxlength="64"')+field('新密码（留空不修改）','newPassword','','password','minlength="12" maxlength="256" autocomplete="new-password"')+`<label>允许来源，每行一个 CIDR 网段<textarea name="allow" placeholder="192.168.1.0/24">${esc((data.allow||[]).join('\n'))}</textarea></label>`
 if(op==='mfa-set')fields=authQR(extra.qr)+box('新身份验证器密钥',extra.secret)+otp('newCode','新动态口令')
 const verify=['account','mfa-start'].includes(op)||Date.now()/1000>=data.mfaUntil-5
 const heading=events[op]||'更换身份验证器'
 popup(heading,`<form>${d?`<div class="box">${esc(d.name)} ${extra.token?`· ${esc(extra.token)}`:''}</div>`:''}
 ${warnings[op]?`<p>${warnings[op]}</p>`:''}${fields}${pass}${verify?otp('code','当前动态口令'):''}
 <div class="error" role="alert"></div>
 <div class="row end">${btn('close','取消')}<button class="${['delete','unbind','revoke','reject'].includes(op)?'danger':'primary'}" type="submit">${heading}</button></div></form>`)
 const form=find('form',modal)
 attach(form,async v=>{
  for(const k of ['days','rate','streams'])if(k in v)v[k]=Number(v[k])
  if('allow'in v)v.allow=v.allow.split(/\s+/).filter(Boolean)
  if(op==='approve'||op==='reject')v.key=d.pending
  const payload={...v,action:op,id:d?.id,token:extra.token,reference:extra.reference}
  const result=await request(payload)
  if(result.secret){mutate('mfa-set',null,result);return}
  if(result.token){issued(result);await load();return}
  closeModal()
  await load()
  flash(heading+'已完成')
 })
}
async function load(background=false){
 const current=++seq
 const next=await request(null,background)
 if(current!==seq)return
 data=next;draw()
}
document.addEventListener('click',async e=>{
 const b=e.target.closest('button[data-op]')
 if(!b)return
 const op=b.dataset.op,id=b.closest('[data-id]')?.dataset.id,d=data.devices?.find(it=>it.id===id)
 try{
   if(op==='copy'){
     try{await navigator.clipboard.writeText(b.dataset.value);b.setAttribute('aria-label','已复制');b.textContent='已复制'}
     catch{const item=b.closest('.box,.devline')?.querySelector('code');if(item){const range=document.createRange();range.selectNodeContents(item);getSelection().removeAllRanges();getSelection().addRange(range)}}
     return
   }
   if(op==='close'){closeModal();return}
   if(op in pages){page=op;draw();return}
   if(op==='refresh'){await load();return}
   if(op==='pin'){popup('服务端证书',`<div class="stack">${box('SHA-256 指纹',data.pin)}<p>请与服务器本机显示的指纹核对。有效期至 ${esc(when(data.expires))}。</p></div>`);return}
   if(op==='logout'){await request({action:'logout'});page='devices';await load();return}
   if(op==='detail'){detail(d);return}
   mutate(op,d,{token:b.closest('[data-token]')?.dataset.token,reference:b.dataset.ref})
 }catch(err){flash(err.message)}
})
load().catch(e=>{main.textContent=e.message})
setInterval(()=>{if(data.account&&!modal.open&&!document.hidden)load(true).catch(e=>flash(e.message))},7000)
