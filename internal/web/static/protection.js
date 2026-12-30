import {$,api,formTabs,formNav,esc,date,action,icon,field,hint,check,notice} from './core.js'

const labels={slider:'滑块对齐',click:'图形点击',recognize:'数字识别',math:'算式计算'}
const lines=v=>v.split(/[\s,，]+/).map(x=>x.trim()).filter(Boolean)
const ipBox=(label,name,values)=>`<label class="field"><span>${label}</span><textarea rows="4" spellcheck="false" name="${name}" placeholder="每行一个地址或网段">${esc((values||[]).join('\n'))}</textarea></label>`

export async function loginProtection(root){
 let active='challenge'
 const show=data=>{
  const p=data.policy
  root.innerHTML=`<form class="stack guard-config">
    <div class="section-title"><div><h2>登录防护</h2><small>当前地址 · <span class="selectable">${esc(data.current)}</span></small></div><button class="btn primary" type="submit">${icon('check',16)}保存设置</button></div>
    ${data.warning?hint(data.warning,'warning'):''}
    ${formNav({challenge:'验证码',block:'自动封禁',lists:'访问名单',bans:'临时封禁'})}
    <section class="card stack" data-fields="challenge">
     <div class="space-between"><h3>登录验证码</h3>${check('启用','captcha',p.captcha)}</div>
     <div class="line wrap">${Object.entries(labels).map(([k,v])=>check(v,'kinds',p.kinds?.includes(k),k)).join('')}</div>
     <small>每次从选中的题型随机出题。题目在本机生成，2 分钟内有效，只能提交一次。</small>
    </section>
    <section class="card stack" data-fields="block">
     <div class="space-between"><h3>自动封禁</h3>${check('启用','auto',p.auto)}</div>
     <div class="grid3">${field('统计窗口（分钟）','windowMinutes',p.windowMinutes,'number','min="1" max="1440" required')}${field('失败次数','failures',p.failures,'number','min="2" max="30" required')}${field('封禁时长（分钟）','blockMinutes',p.blockMinutes,'number','min="1" max="10080" required')}</div>
     <small>同一来源的密码、图形验证和两步验证失败会累计，成功登录后清零。关闭自动封禁会解除已有临时封禁。</small>
    </section>
    <section class="card stack" data-fields="lists">
     <div class="space-between wrap"><h3>IP 访问规则</h3>${check('仅允许白名单','allowOnly',p.allowOnly)}</div>
     <div class="grid2">${ipBox('白名单 · 免自动封禁','allow',p.allow)}${ipBox('黑名单 · 拒绝登录','deny',p.deny)}</div>
     <small>支持 IPv4、IPv6 和 CIDR，例如 192.168.1.0/24。黑名单优先，白名单仍需验证身份。固定规则也适用于 WebDAV。</small>
     ${hint('规则只影响新的网页登录和 WebDAV 访问。共享代理下可能有多个设备使用同一个来源地址。')}
    </section>
    <div class="form-error" role="alert"></div>
    <section class="card stack" data-fields="bans">
     <div class="space-between"><h3>临时封禁 · ${data.blocks.length}</h3><button type="button" class="btn compact" data-refresh>${icon('refresh',15)}刷新</button></div>
     <div class="guard-bans"></div>
    </section>
   </form>`
  const form=$('form',root),error=$('.form-error',root)
  formTabs(form,active,key=>active=key)
  function bans(list){
   $('.guard-bans',root).innerHTML=list.length?list.map(x=>`<div class="space-between wrap"><span class="selectable">${esc(x.source)}</span><small>至 ${date(x.until)}</small><button class="btn compact" type="button" data-unblock="${esc(x.source)}">解除</button></div>`).join(''):'<small>没有临时封禁的地址</small>'
   $('[data-refresh]',root).parentElement.querySelector('h3').textContent='临时封禁 · '+list.length
  }
  bans(data.blocks)
  form.onsubmit=async e=>{
   e.preventDefault()
   const d=new FormData(form),b=$('button[type=submit]',form)
   if(d.has('captcha')&&!d.getAll('kinds').length){
    $('[data-section=challenge]',form).click();error.textContent='请选择至少一种验证码';return
   }
   const policy={captcha:d.has('captcha'),kinds:d.getAll('kinds'),auto:d.has('auto'),windowMinutes:+d.get('windowMinutes'),failures:+d.get('failures'),blockMinutes:+d.get('blockMinutes'),allowOnly:d.has('allowOnly'),allow:lines(d.get('allow')),deny:lines(d.get('deny'))}
   b.disabled=true;error.textContent=''
   try{
    const result=await api('login-protection',{action:'configure',revision:data.revision,policy})
    if(form.isConnected)show(result)
    notice('登录防护已保存')
   }catch(e){error.textContent=e.message;error.scrollIntoView({block:'nearest'});b.disabled=false}
  }
  form.onclick=async e=>{
   const b=e.target.closest('[data-unblock],[data-refresh]')
   if(!b)return
   b.disabled=true
   try{
    const source=b.dataset.unblock
    const result=await api('login-protection',source?{action:'unblock',source}:undefined)
    if(form.isConnected)bans(result.blocks)
    if(source)notice('已解除临时封禁')
   }catch(e){error.textContent=e.message}
   finally{b.disabled=false}
  }
 }
 try{const data=await api('login-protection');if(root.isConnected)show(data)}
 catch(e){root.innerHTML=hint(e.message,'warning')}
}

export function challengeForm(box){
 let question,answer,generation=0
 const head=title=>`<div class="space-between"><b>${esc(title)}</b><button type="button" class="captcha-refresh" aria-label="换一道图形验证码">${icon('refresh',15)}换一题</button></div>`
 async function load(){
  const seq=++generation
  question=null;answer=null
  box.innerHTML='<small>正在生成验证码…</small>'
  try{
   const q=await api('login-challenge')
   if(!box.isConnected||seq!==generation)return
   if(!q.id){box.hidden=true;question={};return}
   box.hidden=false
   question=q
   const picture=`<img draggable="false" alt="${esc(q.prompt)}" src="data:image/png;base64,${q.image}" width="320" height="104">`
   const tap=q.kind==='click',slider=q.kind==='slider'
   box.innerHTML=head(q.prompt)+`<div class="captcha-picture ${tap?'target':''}" ${tap?'role="group" tabindex="0" aria-label="方向键移动选择点，或直接点击图案"':''}>${picture}<i hidden></i></div>`+
    (slider?'<input type="range" aria-label="滑动对齐" min="0" max="319" step="1" value="0">':
     tap?'<small>点选图形，或使用方向键移动标记</small>':
     `<input aria-label="图形验证码" type="text" inputmode="numeric" autocomplete="off" maxlength="5" placeholder="${q.kind==='math'?'输入结果':'输入图中数字'}" required>`)
   const place=(x,y)=>{
    answer={id:q.id,x:Math.max(0,Math.min(319,x)),y:Math.max(0,Math.min(103,y))}
    const cursor=$('i',box);cursor.hidden=false
    cursor.style.left=(answer.x/320*100)+'%';cursor.style.top=(answer.y/104*100)+'%'
   }
   if(slider){
    const range=$('input',box)
    range.oninput=()=>place(+range.value,52)
    range.oninput()
   }
   if(tap){
    const scene=$('.captcha-picture',box)
    scene.onclick=e=>{const r=scene.getBoundingClientRect();place(Math.round((e.clientX-r.left)*320/r.width),Math.round((e.clientY-r.top)*104/r.height))}
    scene.onkeydown=e=>{
     const arrow={ArrowLeft:[-1,0],ArrowUp:[0,-1],ArrowRight:[1,0],ArrowDown:[0,1]}[e.key]
     if(!arrow)return
     e.preventDefault()
     const step=e.shiftKey?1:8
     place((answer?.x??160)+step*arrow[0],(answer?.y??52)+step*arrow[1])
    }
   }
  }catch(e){box.innerHTML=head('图形验证')+'<small role="alert">'+esc(e.message)+'</small>'}
  $('.captcha-refresh',box)?.addEventListener('click',load)
 }
 load()
 return {
  load,
  value(){
   if(!question)throw Error('请等待验证码显示或换一题')
   if(!question.id)return undefined
   if(question.kind==='click'&&!answer)throw Error('请先点选图中的目标')
   return answer||{id:question.id,text:$('input',box).value}
  }
 }
}
