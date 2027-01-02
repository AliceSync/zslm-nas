import {$,api,esc,icon,action,select,check,hint,bytes,date,hostAction,notice,serverNow,loading} from './core.js'
import {sync} from './overview.js'

const id=d=>[d.model,d.serial&&'SN '+d.serial,d.wwn&&'WWN '+d.wwn].filter(Boolean).join(' · ')
const disk=(text,d)=>d?`<div class="card stack compact recovery-drive"><strong>${esc(text)} · ${esc(d.name)} · ${bytes(d.size)}</strong><small class="selectable">${esc(id(d))}</small></div>`:''
const stages={open:'激活阵列',select:'核对替换盘',working:'重建或检查中',verify:'核对一致性',ready:'恢复读写'}
function progress(r){
 if(!r.progress)return ''
 const match=/^(\d+)\s*\/\s*(\d+)$/.exec(r.progress)
 if(!match||!Number(match[2]))return `<small class="selectable">${esc(r.progress)}</small>`
 const pct=Math.min(100,100*Number(match[1])/Number(match[2])).toFixed(1)
 const speed=r.rateKiB?bytes(r.rateKiB*1024)+'/s':'等待速率'
 const eta=r.seconds?' · 预计剩余 '+(r.seconds>=3600?(r.seconds/3600).toFixed(1)+' 小时':Math.ceil(r.seconds/60)+' 分钟'):''
 return `<div class="stack compact"><div class="line wrap"><b>${pct}%</b><small>${speed}${eta}</small></div><progress value="${pct}" max="100" aria-label="当前进度"></progress></div>`
}

export function recoveryButton(v){
 if(v.mounted||!['ready','offline'].includes(v.stage)||['0','single','zfs','zfs-stripe'].includes(v.level))return ''
 return action(v.replacement?'查看重建':'诊断与重建','recover','activity','compact',`data-volume="${esc(v.name)}"`)
}

// The diagnosis does not publish the array or submit a repair. Keep a single
// owner window and at most one refresh request in flight.
export function recoveryView(w,back){
 let volume,report,sequence=0,reading=false,running=false,last=0
 function draw(body){
  const root=$('.recovery-pane',w.body)
  if(!root)return
  root.innerHTML=`<div class="section-title"><div><h2>${esc(volume.displayName||volume.name)} · 恢复</h2>
   <small class="selectable">${esc(volume.name)}　${esc(volume.uuid)}</small></div>
   <div class="toolbar">${action('重新诊断','recovery-refresh','refresh','compact')}${action('返回','recovery-back','left','compact')}</div></div>`+body
 }
 function display(r){
  const options=Object.fromEntries((r.candidates||[]).map(d=>[d.name,`${d.name} · ${bytes(d.size)} · ${id(d)}`]))
  const choices=r.step==='select'?(r.candidates?.length?select('空闲整盘','replaceDisk',{'':'请选择替换盘',...options},'','required')+
   '<small>容量不能小于故障盘。多出的空间不会自动扩容。</small>'+action('检查替换盘','replace-preview','disk','primary'):
   hint('没有符合条件的替换盘。请接入容量不小于故障盘、逻辑扇区相同且无占用的空盘后重新诊断。','warning')):''
  draw(`<div class="stack"><section class="card stack">
   <div class="line">${icon('shield',19)}<strong>${esc(stages[r.step])}</strong></div><p>${esc(r.detail)}</p>
   ${progress(r)}${r.step==='working'?'<small>进度定时刷新，关闭窗口不影响内核任务。</small>':''}
   ${r.step==='open'?action('仅激活，不挂载','recover-open','storage','primary'):''}
   ${r.step==='verify'?action('开始一致性检查','recover-verify','activity','primary'):''}
   ${r.step==='ready'?action('核验并恢复读写','recover-resume','disk','primary'):''}
   </section>${disk('原成员（登记时）',r.failed)}${disk('已登记替换盘',r.target)}
   ${choices}
   ${hint('请保留原盘与独立备份。重建会增加剩余磁盘负载，期间请勿断电、拔盘或强制卸载。','warning')}
   </div>`)
 }
 async function read(){
  if(!volume||reading)return
  const ticket=sequence
  reading=true
  try{
   const result=await api('host?op=recovery-status&name='+encodeURIComponent(volume.name),undefined,{background:true})
   if(ticket!==sequence||w.closed)return
   report=result.recovery
   display(report)
  }catch(e){
   if(ticket!==sequence||w.closed)return
   report=null
   draw(hint(e.message,'warning')+hint('数据仍保持离线。请先核对物理磁盘、成员序列号和服务日志，再重新诊断。'))
  }finally{if(ticket===sequence){reading=false;last=performance.now()}}
 }
 async function replace(){
  const name=volume.name,choice=$('select[name=replaceDisk]',w.body)?.value
  if(!choice)throw Error('请选择空闲的替换盘')
  const req={name,disks:[choice]}
  const {recovery:p}=await hostAction({...req,op:'replace-plan'})
  if(!p||w.closed)return
  const done=await w.dialog('确认更换成员 · '+(volume.displayName||name),
   disk('故障成员',p.failed)+disk('将被改写的替换盘',p.target)+
   hint('新盘上的内容将丢失。故障盘不会被格式化。预览有效至 '+date(p.expires)+'。','danger')+
   checkBackup(),{wide:true,danger:true,pass:true,ok:'开始换盘',progress:'正在核验成员…',submit:x=>{
    if(serverNow()>Date.parse(p.expires))throw Error('预览已过期，请重新检查替换盘')
    return hostAction({...req,op:'replace',token:p.token},x.password)
   }})
  if(done){notice('已提交重建。通过一致性检查后方可恢复写入。');await read()}
 }
 async function act(op){
  if(op==='recovery-back')return back()
  if(reading||running||!volume)return
  if(op==='recovery-refresh')return read()
  if(!report)return
  running=true
  try{
   if(op==='replace-preview')return await replace()
   const cfg={
    'recover-open':['仅激活阵列','按原始标识组装或导入池。文件服务保持关闭。','recovery-open'],
    'recover-verify':['启动一致性检查','检查会读取成员数据并增加磁盘负载，ZFS 可能自动修正损坏的副本。','recovery-check'],
    'recover-resume':['恢复读写','核对成员、文件系统标识和健康状态后再开放访问。请确认备份与硬件状态。','mount']
   }[op]
   if(!cfg)return
   const name=volume.name,token=report.token
   const result=await w.dialog(cfg[0],hint(cfg[1],'warning'),{ok:cfg[0],submit:()=>hostAction({op:cfg[2],name,token})})
   if(!result||w.closed)return
   if(cfg[2]==='mount'){await sync(true);notice('存储池已恢复读写');return await back('pools')}
   await read()
  }finally{running=false}
 }
 function close(){sequence++;volume=null;report=null;reading=false}
 w.clean.push(close)
 w.repeat(async()=>{
  if(!volume||running||reading||report?.step!=='working'||w.layers.length||performance.now()-last<4500)return
  await read()
 },2500)
 return {act,close,show:async v=>{close();volume=v;draw(loading());await read()}}
}
const checkBackup=()=>check('已核对故障盘和替换盘的序列号，并确认独立备份可恢复','accept',false,'yes','required')
