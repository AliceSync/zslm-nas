// A Linux device name is not a stable disk identifier. The agent reports
// today's unique hardware matches in the original record's order.
export function memberInfo(volume,arrays=[],reports={}){
 const disks=volume.disks||[]
 const matches=volume.uuid?arrays.filter(a=>a.uuid===volume.uuid):[]
 const array=matches.length===1?matches[0]:null
 const report=reports?.[volume.name]
 const entries=Array.isArray(report)&&report.length===disks.length?report:[]
 const labels={missing:'未检测到',ambiguous:'标识重复',changed:'标识或规格变化',unknown:'无法核验'}
 const rows=disks.map((d,i)=>{
  const entry=entries[i]
  const current=entry?.state==='matched'&&entry.current||''
  const state=current?'当前 '+current:Object.hasOwn(labels,entry?.state)?labels[entry.state]:labels.unknown
  const identity=[d.serial&&'SN '+d.serial,d.wwn&&'WWN '+d.wwn].filter(Boolean).join(' · ')||'原始标识缺失'
  return {current,state,identity}
 })
 const current=rows.map(r=>r.current).filter(Boolean)
 const known=new Set(current)
 const full=rows.length>=2&&known.size===rows.length
 const assembled=!!(array&&full&&array.level==='raid'+volume.level&&
  array.disks?.length===rows.length&&new Set(array.disks).size===rows.length&&array.disks.every(x=>known.has(x)))
 const summary=assembled?array.disks.join(' + '):'已识别 '+known.size+' / '+rows.length+' 块原盘'
 const missing=rows.filter(r=>!r.current).map(r=>r.identity+' · '+r.state)
 let warning=''
 if(matches.length>1)warning='发现重复的阵列 UUID。请先检查设备和备份。'
 else if(missing.length)warning=missing[0]+(missing.length>1?'，另有 '+(missing.length-1)+' 块待核验':'')+'。请按序列号或 WWN 核对原盘。'
 else if(!array)warning='尚未识别到对应的 MD 阵列。请先检查介质与备份。'
 else if(!assembled)warning='当前阵列与登记的成员或级别不符，请先暂停写入。'
 const canMount=!!(assembled&&['formatted','ready'].includes(volume.stage)&&
  array.degraded===0&&array.size>0&&['active','active-idle','clean','read-auto'].includes(array.state))
 return {array,rows,summary,warning,canMount}
}
