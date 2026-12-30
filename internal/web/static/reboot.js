import {$,api,demo,state,icon} from './core.js'

const storage='zslm-reboot-v1', lifetime=15*60*1000
let panel,timer
function remember(item){
 try{
  if(item)sessionStorage.setItem(storage,JSON.stringify(item))
  else sessionStorage.removeItem(storage)
 }catch{} // Private browser sessions can still watch without reload support.
}
function close(){
 clearTimeout(timer)
 remember(null)
 if(panel){panel.close();panel.remove();panel=null}
 state.restarting=false
}
function paint(stage){
 const copy={
  sending:['正在提交重启请求','正在检查下载、写入和存储任务。'],
  waiting:['系统正在重启','连接会暂时中断，页面将自动检查。'],
  uncertain:['等待系统响应','连接已中断，尚未确认重启请求。请勿重复提交。'],
  offline:['等待'+(state.me.systemName||'作死Nas')+' 上线','正在等待系统启动并恢复 HTTPS 服务。'],
  ready:['系统已重新上线','重启完成，请重新登录管理桌面。'],
  timeout:['暂未确认系统上线','请在本机控制台核对地址和证书指纹。若地址未变，请检查网络或主机状态。']
 }
 if(!panel){
  panel=document.createElement('dialog')
  panel.className='reboot-panel glass'
  panel.setAttribute('aria-labelledby','restart-title')
  panel.addEventListener('cancel',e=>e.preventDefault())
  panel.innerHTML='<div class="reboot-orbit"><img src="/logo.svg" alt=""></div><div aria-live="polite" aria-atomic="true"><h1 id="restart-title"></h1><p></p></div><small></small><div class="reboot-actions"></div>'
  document.body.append(panel)
  panel.showModal()
 }
 panel.dataset.phase=stage
 $('h1',panel).textContent=copy[stage][0]
 $('p',panel).textContent=copy[stage][1]
 const next=$('.reboot-actions',panel)
 next.replaceChildren()
 if(stage==='ready'||stage==='timeout'){
  $('small',panel).textContent=''
  const button=document.createElement('button')
  button.type='button';button.className='btn primary'
  button.innerHTML=icon(stage==='ready'?'arrow':'refresh',18)+(stage==='ready'?'返回登录':'打开登录页')
  button.onclick=()=>{remember(null);location.replace('/')}
  next.append(button)
  button.focus()
 }else if(stage!=='sending'){
  const cancel=document.createElement('button')
  cancel.type='button';cancel.className='btn flat compact'
  cancel.textContent='停止等待'
  cancel.onclick=()=>{remember(null);location.replace('/')}
  next.append(cancel)
 }
}
function watch(item){
 let attempt=0
 function schedule(){
  const remaining=lifetime-(Date.now()-item.start)
  if(remaining<=0||remaining>lifetime+60000){
   remember(null);paint('timeout')
   return
  }
  const delay=Math.min(12000,2500*Math.pow(1.4,attempt++))
  $('small',panel).textContent='约 '+Math.ceil(Math.min(delay,remaining)/1000)+' 秒后再次检查'
  timer=setTimeout(check,Math.min(delay,remaining))
 }
 async function check(){
  if(Date.now()-item.start>=lifetime){remember(null);paint('timeout');return}
  const ctl=new AbortController(),stop=setTimeout(()=>ctl.abort(),6000)
  try{
   const res=await fetch('/api/reboot-status',{cache:'no-store',credentials:'omit',redirect:'error',signal:ctl.signal,headers:{'X-ZSLM-Reboot':item.ticket}})
   if(!res.ok)throw Error()
   const data=await res.json()
   if(data.rebooted===true){remember(null);paint('ready');return}
   paint('waiting')
  }catch{paint('offline')}
  finally{clearTimeout(stop)}
  // Schedule only after the entire response, including its body, completes.
  schedule()
 }
 schedule()
}
export function resumeReboot(){
 let item
 try{item=JSON.parse(sessionStorage.getItem(storage))}catch{}
 if(!item||!/^[a-f0-9]{48}$/.test(item.ticket)||!Number.isFinite(item.start)||Math.abs(Date.now()-item.start)>lifetime){
  remember(null);return false
 }
 state.restarting=true
 paint('waiting');watch(item);return true
}
export async function requestPower(action,confirm){
 if(demo()||action!=='reboot')return api('power',{action,confirm})
 if(confirm!=='REBOOT')throw Error('请输入正确的电源确认短语')
 const ticket=Array.from(crypto.getRandomValues(new Uint8Array(24)),v=>v.toString(16).padStart(2,'0')).join('')
 const item={ticket,start:Date.now()}
 state.restarting=true
 remember(item)
 paint('sending')
 const ctrl=new AbortController(),limit=setTimeout(()=>ctrl.abort(),20000)
 try{
  await api('power',{action,confirm,watch:ticket},{signal:ctrl.signal})
  paint('waiting')
 }catch(e){
  if(e.status&&e.status!==502&&e.status!==504){close();throw e}
  // Shutdown can close the socket before the acknowledgement arrives.
  paint('uncertain')
 }finally{clearTimeout(limit)}
 $('#desktop').hidden=true
 watch(item)
 return true
}
