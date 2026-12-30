import {action,$,api,prompts,field,check,hint,date,esc,notice} from './core.js'

export async function configurePort(owner=null){
 const {dialog}=prompts(owner)
 const status=await api('entrance')
 if(status.trial){
  const {trial,trialId,reached:here}=status
  const url=new URL('/',location.origin)
  if(!here)url.port=String(trial.port)
  url.hash='web-port'
  const redirect=trial.port===443?'使用默认 HTTPS 入口。':trial.from443?'确认后，443 将跳转到新端口。':'确认后，443 将停止监听。'
  const body=hint('请在 '+date(status.deadline)+' 前从新入口确认，超时会恢复原设置。'+redirect)+
   (here?`<div class="codebox selectable">${esc(url.origin)}</div>`:
    `<a class="codebox selectable" target="_blank" rel="noopener noreferrer" href="${esc(url.href)}">${esc(url.origin)}</a>`+
    hint('保留本页，在新标签页确认。打不开可回到这里取消。通过端口映射访问时，请手动打开映射后的新地址并进入网页管理端口设置。'))
  const cancel=action('取消试用','cancelPort','','compact')
  const done=await dialog('试用 HTTPS 端口 '+trial.port,body+cancel,{
   ready:form=>{
    if(!here){
     const open=$('a',form).cloneNode(false)
     open.className='btn primary'
     open.textContent='打开新地址'
     $('footer',form).append(open)
    }
    const button=$('[data-act=cancelPort]',form)
    button.onclick=async()=>{
     button.disabled=true
     try{
      await api('entrance',{action:'cancel',trialId})
      form.closest('dialog').close()
      history.replaceState(null,'','/')
      notice(here&&trial.port!==status.port?'已取消，请返回原管理页面。':'已取消端口试用')
     }catch(e){$('.form-error',form).textContent=e.message;button.disabled=false}
    }
   },
   ok:here?'确认并保存':false,cancel:'暂不处理',
   submit:()=>api('entrance',{action:'confirm',trialId})
  })
  if(done?.port){history.replaceState(null,'','/');notice('入口已保存，HTTPS 端口为 '+done.port)}
  return
 }
 const next=await dialog('网页管理端口',
  (status.warning?hint(status.warning,'warning'):'')+
  (status.certificate?.warning?hint(status.certificate.warning,'warning'):'')+
  (status.certificate?.fingerprint?`<p>${status.certificate.local?'本机签发':'自备证书'} · 有效期至 ${date(status.certificate.until)}</p><div class="codebox selectable">SHA-256<br>${esc(status.certificate.fingerprint)}</div>`:'')+
  field('HTTPS 端口','port',status.port,'number','min="443" max="65535" required')+
  check('使用其他端口时，允许从 443 跳转','from443',status.from443)+
  hint(status.http?'HTTP 80 会自动跳转到 HTTPS。新端口需在两分钟内验证。':'80 正被占用，未启动 HTTP 跳转。','info')+
  hint('可用 443 或 1024 至 65535。切换后请同步更新 WebDAV 和网络映射。'),{
   ok:'试用新端口',ready:form=>{
    const toggle=()=>{form.elements.from443.disabled=Number(form.elements.port.value)===443}
    toggle()
    form.elements.port.oninput=toggle
   },
   submit:x=>api('entrance',{action:'try',port:Number(x.port),from443:!!x.from443})
  })
 if(next)return configurePort(owner)
}
