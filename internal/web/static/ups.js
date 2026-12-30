import {$,$$,hostInfo,hostAction,esc,field,select,check,action,icon,loading,hint,pill,date,notice,openApp,state} from './core.js'

const modes={off:'关闭监测',usb:'本机 USB HID',network:'网络 NUT'}
const line=(left,right)=>`<div class="net-row"><span>${esc(left)}</span><strong class="selectable">${esc(right||'—')}</strong></div>`
const source=p=>p.mode==='usb'?p.usb:p.mode==='network'?p.name+' @ '+p.host+(p.tls?' · TLS':' · 明文'):''
const percent=n=>Number.isFinite(n)?n+'%':'未报告'
const duration=n=>Number.isFinite(n)?(n>=60?Math.floor(n/60)+' 分 ':'')+Math.floor(n%60)+' 秒':'未报告'
function status(d){
 const p=d.policy,r=d.reading,off=p.mode==='off',trusted=p.mode==='usb'||p.tls
 const label=off?'已停用':d.warning?'需要检查':!r?'等待采样':r.battery?r.low?'电量不足':'电池供电':'市电供电'
 const disabled=!p.shutdown&&(!trusted||!r||r.battery||r.inhibit||r.low||d.warning)
 const conditions=['持续报告低电量',p.charge?'电量降至 '+p.charge+'%':'',p.delay?'停电满 '+duration(p.delay):''].filter(Boolean)
 return `<div class="card stack ups-status">
  <div class="space-between wrap"><div class="line wrap"><h2>不间断电源</h2>${pill(label,d.warning||r?.low?'red':r?.battery?'orange':off||!r?'gray':'green')}</div>
   <div class="toolbar wrap">${action(off?'接入 UPS':'设备设置','ups-source','settings','compact primary')}${!off?action('停用','ups-stop','stop','compact'):''}</div>
  </div>
  ${d.warning?hint(d.warning,'warning'):''}
  ${off?'<p>通过 USB 连接受支持的 UPS，或读取局域网 NUT 服务器。停电和低电量提醒可在个人设置中订阅系统通知。</p>':line(modes[p.mode],source(p))}
  ${r?`<div class="space-between wrap"><b>${esc(r.model||'UPS')} · ${esc(r.status)}</b><small>采样于 ${date(d.checked)}</small></div>
   <div class="grid3 ups-values"><div>${icon('power')}电量<strong>${percent(r.charge)}</strong></div><div>${icon('clock')}预计续航<strong>${duration(r.runtime)}</strong></div><div>${icon('activity')}负载<strong>${percent(r.load)}</strong></div></div>`:''}
  ${d.since?line('电池供电开始',date(d.since)):''}
  ${r?.replace?hint('UPS 报告需要更换电池。','warning'):''}
  ${r?.inhibit?hint('UPS 正在测试或状态不适合执行关机，自动关机暂停。','warning'):''}
  ${d.pending?hint(d.pending+'。系统将复核状态后申请正常关机。','warning'):''}
  ${!d.driver?`<div class="line wrap"><span class="grow">USB 驱动需安装 Debian nut-server</span>${action('安装组件','installUPS','plus','compact')}</div>`:p.mode!=='network'?`<div class="line wrap"><small class="grow">可用 USB 设备 · ${d.devices?.length||0}</small>${action('驱动日志','ups-log','log','compact')}</div>`:''}
 </div>
 ${off?'':`<div class="card stack">
  <div class="space-between wrap"><h2>掉电保护</h2>${action('配置策略','ups-policy','shield','compact',disabled?'disabled':'')}</div>
  ${line('自动关机',p.shutdown?'已启用':'关闭 · 仅监测')}
  ${p.shutdown?`<p>${esc(conditions.join('、'))}，满足任一条件时请求安全关机。</p>`:''}
  ${!trusted?hint('明文 NUT 仅用于监测。自动关机需要验证服务端 TLS 证书。','warning'):hint('仅在市电正常时开启自动关机。每 10 秒采样，重复确认掉电后才会执行。断联或数据过期时暂停判断。')}
 </div>`}`
}
function deviceForm(w,d){
 const p=d.policy,choices=Object.fromEntries((d.devices||[]).map(v=>[v.id,(v.label||'USB HID')+' · '+v.id]))
 const options={usb:modes.usb,network:modes.network}
 const selected=p.mode==='off'?(d.driver&&d.devices?.length?'usb':'network'):p.mode
 const body=select('设备来源','mode',options,selected)+
  `<div class="stack" data-mode="usb">${d.driver?Object.keys(choices).length?select('USB 设备','usb',choices,p.usb,'required')+hint('使用独立 NUT 驱动读取状态。请勿同时让其他驱动接管此设备。'):hint('尚未找到唯一匹配的 USB UPS。请检查连接并刷新。同型号多台设备建议通过 NUT 服务分别管理。','warning'):hint('请先从 UPS 页面安装 USB 驱动组件。','warning')}</div>
  <div class="stack" data-mode="network">
   <div class="grid2">${field('私网 IP · TCP 3493','host',p.host||'','text','required maxlength="45" placeholder="192.168.1.12"')}${field('NUT 设备名','name',p.name||'ups','text','required maxlength="63"')}</div>
   ${check('使用 STARTTLS 验证服务器','tls',p.tls)}
   <div class="stack" data-verified>
    ${field('证书域名，留空验证 IP','server',p.server||'','text','maxlength="253" placeholder="ups.example.org"')}
    <label class="field"><span>专用 CA 公钥证书（可选）</span><textarea rows="3" name="ca" spellcheck="false" maxlength="8192" placeholder="PEM 格式，留空使用系统信任库">${esc(p.ca||'')}</textarea></label>
   </div>
   <small>仅请求设备状态。未启用 TLS 时仅监测，请使用可信的隔离网络。</small>
  </div>`+hint('保存设备将切换为仅监测。请核对电源状态后单独开启自动关机。',p.shutdown?'warning':'info')
 return w.dialog('连接不间断电源',body,{ok:'保存并监测',wide:true,ready:form=>{
  const f=form.elements
  function sync(){
   for(const box of $$('[data-mode]',form)){
    box.hidden=box.dataset.mode!==f.mode.value
    for(const el of $$('input,select,textarea',box))el.disabled=box.hidden
   }
   const secure=$('[data-verified]',form)
   secure.hidden=f.mode.value!=='network'||!f.tls.checked
   f.server.disabled=f.ca.disabled=secure.hidden
  }
  form.addEventListener('change',sync);sync()
 },submit:x=>{
  if(x.mode==='usb'&&!Object.hasOwn(choices,x.usb))throw Error('请连接受支持的 USB UPS 并刷新列表')
  const policy=x.mode==='usb'?{mode:x.mode,usb:x.usb}:
    {mode:'network',name:x.name.trim(),host:x.host.trim(),tls:!!x.tls,server:x.server?.trim()||'',ca:x.ca?.trim()||''}
  return save(d,policy)
 }})
}
const save=(d,ups)=>hostAction({op:'ups',action:'save',token:d.token,ups,confirm:ups.shutdown?'UPS-SHUTDOWN':''})
function policyForm(w,d){
 const p=d.policy
 return w.dialog('掉电保护 · '+source(p),
  check('掉电时允许系统自动关机','shutdown',p.shutdown)+
  `<div data-triggers class="stack">
   <p>持续报告低电量时自动关机。还可以设置下方任一条件，填 0 关闭对应条件。</p>
   <div class="grid2">${field('电池供电时间（秒）','delay',p.delay||0,'number','min="0" max="86400" required')}${field('电量阈值（%）','charge',p.charge||0,'number','min="0" max="100" required')}</div>
   ${hint('至少连续三次确认后，系统请求虚拟机正常关机。维护、阵列异常或虚拟机未退出时会等待并重试。请预留足够续航。','warning')}
   ${check('我确认此 UPS 为本机供电，允许触发正常关机','accept',false,'yes','required')}
  </div>`,{ok:'保存策略',ready:form=>{
    const f=form.elements
    const sync=()=>{
     const off=!f.shutdown.checked
     $('[data-triggers]',form).hidden=off
     f.delay.disabled=f.charge.disabled=f.accept.disabled=off
    }
    f.shutdown.onchange=sync;sync()
   },submit:x=>{
    if(x.shutdown&&+x.delay>0&&+x.delay<30)throw Error('延迟至少 30 秒，填 0 可关闭时间条件')
    return save(d,{...p,shutdown:!!x.shutdown,delay:+x.delay||0,charge:+x.charge||0})
   }})
}
export function powerPane(w,redraw){
 let data,error='',seq=0
 function html(){
  if(state.me.remote)return hint('请在 NAS 直连入口管理供电设备。')
  if(error)return hint(error,'warning')
  return data?status(data):loading()
 }
 async function load(){
  if(w.closed||state.me.remote)return
  const now=++seq
  try{
   const d=(await hostInfo('ups')).ups
   if(now!==seq||w.closed)return
   if(!error&&JSON.stringify(d)===JSON.stringify(data))return
   data=d;error='';redraw()
  }catch(e){if(now===seq&&!w.closed){error=e.message;redraw()}}
 }
 async function act(op){
  if(!data||state.me.remote)return
  if(op==='ups-log')return openApp('events',{tab:'journal',unit:'zslm-nas-ups.service'})
  const next=op==='ups-source'?await deviceForm(w,data):op==='ups-policy'?await policyForm(w,data):
   op==='ups-stop'?await w.dialog('停用 UPS 监测',hint('停止采样并清除本机关机策略，外部 NUT 服务不受影响。','warning'),{danger:true,ok:'停用',submit:()=>save(data,{mode:'off'})}):null
  if(!next||w.closed)return
  seq++;data=next.ups;error='';redraw();notice('已更新 UPS 设置')
 }
 let checked=0
 return {html,act,load,tick:()=>{
  if(data?.policy.mode!=='off'&&Date.now()-checked>9000){checked=Date.now();return load()}
 }}
}
