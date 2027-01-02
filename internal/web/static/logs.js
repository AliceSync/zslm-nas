import {prompts,$,state,api,icon,esc,date,action,tool,pill,select,pre,hint,empty,loading,openApp,hostInfo,localDownload,admin} from './core.js'
import {labelEvent} from './overview.js'
import {jobLabel,stages,liveReport} from './appliance.js'
const {view}=prompts('events')

export async function events(w,params={}){
 const tabs={user:'用户日志'}
 if(admin()){
  tabs.system='系统日志'
  if(state.me.managed)tabs.maintenance='维护记录'
  tabs.journal='服务日志'
 }
 let tab='user',job='',unit='zslm-nas.service',sources=[],serial=0,all=[],filtered=[],page=0,word='',outcome='',text=''
 const size=60
 const recorded=e=>date(e.time)+' · '+(e.user||'—')+' · '+e.source
 const badge=e=>e.stopped?pill('停止','gray'):e.ok?pill('成功'):pill('失败','red')
 function detail(e){
  if(e.jobId&&tabs.maintenance)return navigate({tab:'maintenance',job:e.jobId})
  return view('事件详情',`<div class="card stack"><div class="line">${badge(e)}<b>${esc(labelEvent(e.action))}</b></div><small>${esc(recorded(e))}</small>
   ${e.target?`<div class="codebox selectable">${esc(e.target)}</div>`:''}
   ${e.detail?pre(e.detail):''}<small>UTC · ${esc(e.time)}</small></div>`)
 }
 const heading=()=>`<div class="tabs">${Object.entries(tabs).map(([key,label])=>`<button data-act="logTab" data-tab="${key}" class="${tab===key?'active':''}" aria-pressed="${tab===key}">${label}</button>`).join('')}</div>`
 const controls=()=>`<div class="toolbar">${tool('refresh','重新读取日志','refreshLogs')}${action('导出 JSON','export','download','compact')}</div>`
 function filter(){
  const q=word.trim().toLowerCase()
  filtered=all.filter(e=>(!outcome||(e.stopped?'stop':e.ok?'yes':'no')===outcome)&&[e.user,e.source,e.action,labelEvent(e.action),e.detail,e.target,e.jobId].join(' ').toLowerCase().includes(q))
  page=Math.min(page,Math.max(0,Math.ceil(filtered.length/size)-1))
  const start=page*size
  $('.log-list',w.body).innerHTML=filtered.length?`<div class="space-between"><small>共 ${filtered.length} 条记录</small>
   <div class="toolbar">${tool('left','上一页','prevLog',page?'':'disabled')}<small>${page+1} / ${Math.ceil(filtered.length/size)}</small>${tool('right','下一页','nextLog',start+size>=filtered.length?'disabled':'')}</div></div>
   <div class="table-wrap adapt"><table><thead><tr><th>时间</th><th>账户与来源</th><th>操作与目标</th><th>结果</th></tr></thead><tbody>
   ${filtered.slice(start,start+size).map((e,i)=>`<tr class="clickable" data-act="detail" data-i="${start+i}">
    <td>${date(e.time)}</td><td><div class="stack-info"><strong>${esc(e.user||'—')}</strong><small>${esc(e.source)}</small></div></td>
    <td><div class="stack-info"><strong>${esc(labelEvent(e.action))}</strong><small>${esc(e.target||e.detail)}</small></div></td>
    <td class="actions">${badge(e)}${tool('right','查看详情','detail')}</td></tr>`).join('')}</tbody></table></div>`:empty('没有匹配的记录','log')
 }
 function renderLog(){
  const note=tab==='system'?'系统组件、管理操作和错误，点击查看详情。':admin()?'所有账户的操作与来源。':'当前账户的操作与来源。'
  w.html(`<div class="page">${heading()}<div class="space-between wrap"><small>${note}</small>${controls()}</div>
   <div class="toolbar"><label class="finder grow">${icon('search',16)}<input type="search" aria-label="筛选日志" placeholder="搜索用户、操作、目标或错误"></label>
   <select aria-label="按结果筛选" class="result-filter"><option value="">全部状态</option><option value="yes">成功</option><option value="no">失败</option>${tab==='system'?'<option value="stop">已停止</option>':''}</select></div>
   <div class="log-list"></div></div>`)
  const query=$('input',w.body),result=$('select',w.body)
  query.value=word;result.value=outcome
  query.oninput=()=>{word=query.value;page=0;filter()}
  result.onchange=()=>{outcome=result.value;page=0;filter()}
  filter()
 }
 function renderJobs(){
  const match=job&&all.find(j=>j.id===job)
  filtered=match?[match]:all
  const notice=job&&!match?hint('该任务已不在保留的维护记录内。请按时间核对服务日志。','warning'):''
  const list=filtered.map((j,i)=>{
   const running=['running','queued'].includes(j.status)
   const label=jobLabel(j),software=['package-plan','package-apply','driver'].includes(j.kind)
   const trace=liveReport(j,false)
   return `<details class="card log-job" ${!i?'open':''} data-job="${esc(j.id)}">
   <summary class="line wrap">${pill(stages[j.status]||j.status,j.status==='error'?'red':running?'blue':j.status==='ok'?'green':'gray')}
    <b class="grow">${esc(label)} ${esc(j.driver)}</b><small>${date(j.started)}</small>${icon('chevron',15)}</summary>
    <div class="stack"><p class="selectable">${esc(j.message||j.current)}</p>
    <small class="mono selectable">${esc(j.id)} ${j.finished?' · 结束于 '+date(j.finished):''}</small>
    ${match?trace.replace('<details ','<details open '):trace}
    <div class="toolbar">${action(running?'查看实时进度':software?'打开软件包':'打开操作系统更新','manageJob','system','compact',`data-target="${software?'software':'patch'}"`)}${action('查看服务日志','jobJournal','log','compact',`data-unit="zslm-nas-maintain@${j.kind==='daily'?'daily':'manual'}.service"`)}</div></div></details>`
  }).join('')
  w.html(`<div class="page">${heading()}<div class="space-between wrap"><small>最近 32 项维护结果与当前任务</small>${controls()}</div>
   ${job?action('全部维护记录','allJobs','left','compact'):''}${notice}${list||empty('暂无维护记录','log')}</div>`)
 }
 async function load(){
  const n=++serial
  w.html(`<div class="page">${heading()}${loading()}</div>`)
  try{
   if(tab==='journal'){
    if(!sources.length)sources=await api('logs?view=sources')
    if(n!==serial||w.closed)return
    if(!sources.includes(unit))unit=sources[0]
    const names={kernel:'当前启动 · 内核警告','zfs-load-module.service':'OpenZFS 模块加载','mdmonitor.service':'MD 阵列监控',
     'zslm-nas-maintain@manual.service':'手动更新与软件包','zslm-nas-maintain@daily.service':'操作系统计划更新'}
    const options=Object.fromEntries(sources.map(k=>[k,k==='kernel'?names[k]:names[k]?names[k]+' · '+k:k]))
    w.html(`<div class="page">${heading()}<div class="space-between wrap">${select('日志来源','logUnit',options,unit)}${controls()}</div>
     <small>最近 100 行，自动隐藏可能含凭据的内容。</small><div class="journal">${loading()}</div></div>`)
    const picker=$('[name=logUnit]',w.body)
    picker.onchange=()=>{unit=picker.value;load()}
    text=''
    try{
     const reply=await hostInfo('logs',unit)
     if(n!==serial||w.closed)return
     text=reply.text||''
     $('.journal',w.body).innerHTML=text?pre(text):empty('暂无该来源的日志','log')
    }catch(e){if(n===serial&&!w.closed)$('.journal',w.body).innerHTML=hint(e.message,'warning')}
    return
   }
   const rows=await api(tab==='maintenance'?'system?view=history':'logs?view='+tab)
   if(n!==serial||w.closed)return
   all=rows||[]
   if(tab==='maintenance')renderJobs()
   else renderLog()
  }catch(e){
   if(n===serial&&!w.closed)w.html(`<div class="page">${heading()}${hint(e.message,'warning')}${action('重试','refreshLogs','refresh')}</div>`)
  }
 }
 function navigate(p={}){
  tab=Object.hasOwn(tabs,p.tab)?p.tab:'user'
  job=p.job||''
  if(p.unit)unit=p.unit
  page=0;word='';outcome=''
  return load()
 }
 w.act=(act,b)=>{
  switch(act){
   case 'logTab':return navigate({tab:b.dataset.tab})
   case 'allJobs':return navigate({tab:'maintenance'})
   case 'jobJournal':return navigate({tab:'journal',unit:b.dataset.unit})
   case 'manageJob':return openApp('system',{tab:b.dataset.target})
   case 'refreshLogs':return load()
   case 'export':return localDownload('zslm-nas-'+tab+'.json',JSON.stringify(tab==='journal'?{unit,text}:filtered,null,2))
   case 'prevLog':page=Math.max(0,page-1);return filter()
   case 'nextLog':page++;return filter()
   case 'detail':return detail(filtered[Number(b.closest('tr').dataset.i)])
  }
 }
 w.navigate=navigate
 w.refresh=load
 await navigate(params)
}
