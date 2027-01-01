import {$,$$,action,admin,api,attempt,bytes,copyText,date,downloadURL,esc,field,hint,join,notice,parent,pathURL,pill,pre,prompts,state} from './core.js'

const names={size:'目录统计',checksum:'文件校验',pack:'压缩',preview:'预览压缩包',extract:'解压'}
const status={queued:'排队中',running:'处理中',done:'已完成',failed:'失败',cancelled:'已取消',expired:'已失效'}
const request=(scope,body,id)=>api('file-jobs?view='+scope+(id?'&id='+pathURL(id):''),body,{background:!body})
export const runningJob=j=>j.state==='queued'||j.state==='running'
export const fileJobs=new Map()
export const archive=v=>!v.dir&&/\.(zip|tar\.gz|tgz|7z)$/i.test(v.name)
let pending,timer,closed=false,last=0
const changed=()=>window.dispatchEvent(new Event('file-jobs'))
window.addEventListener('sessionending',()=>{closed=true;clearTimeout(timer);fileJobs.clear()})

// One request per scope for the whole desktop. Long requests never overlap.
export function refreshJobs(force=false){
 if(closed||pending)return pending
 if(!force&&Date.now()-last<650)return
 clearTimeout(timer)
 const seen=new Set(fileJobs.keys())
 const scopes=admin()?['personal','admin']:['personal']
 pending=Promise.all(scopes.map(scope=>request(scope))).then(groups=>{
  if(closed)return
  for(const j of groups.flat()){
   const old=fileJobs.get(j.id)
   seen.delete(j.id)
   fileJobs.set(j.id,j)
   if(old&&runningJob(old)&&!runningJob(j)&&j.to&&j.state==='done'){
    for(const w of state.windows.values())w.onTransfer?.(parent(j.to))
   }
  }
  for(const id of seen)fileJobs.delete(id)
  last=Date.now()
  changed()
 }).finally(()=>{
  pending=null
  if(!closed&&[...fileJobs.values()].some(runningJob))timer=setTimeout(()=>refreshJobs(true)?.catch(()=>{}),document.hidden?8000:1800)
 })
 return pending
}
async function start(scope,work){
 const j=await request(scope,work)
 if(!closed){
  fileJobs.set(j.id,j)
  changed()
  await pending?.catch(()=>{})
  refreshJobs(true)?.catch(()=>{})
 }
 return j
}
export async function jobAction(j,op){
 if(!j)return
 await request(j.scope,{action:op,id:j.id})
 await pending?.catch(()=>{})
 await refreshJobs(true)
}
function progress(j){
 const p=j.progress,elapsed=(Date.parse(j.finished||new Date())-Date.parse(j.started))/1000
 return `<small>${esc(p.stage||status[j.state])} · ${p.files} 个文件 · ${p.dirs} 个目录 · ${bytes(p.bytes)}${p.total?' / '+bytes(p.total):''}${elapsed>1&&p.bytes?' · '+bytes(p.bytes/elapsed)+'/s':''}</small>
 ${runningJob(j)?`<progress ${p.total?'max="'+p.total+'" value="'+p.bytes+'"':''}></progress>`:''}
 ${j.error?hint(j.error,'warning'):''}`
}
export function jobCard(j,mini=false){
 const p=j.progress,text=names[j.action]+' · '+j.source.split('/').at(-1)+(j.count>1?' 等 '+j.count+' 项':'')
 return `<div class="${mini?'line':'card transfer-row'}" data-job="${j.id}">
 <div class="line grow"><span class="stack-info grow"><strong class="clip">${esc(text)}</strong>
 <small class="clip selectable">${j.scope==='admin'?'文件管理':'我的文件'} · ${esc(mini?bytes(p.bytes):j.source+(j.to?' → '+j.to:''))}</small></span>
 ${pill(status[j.state],j.state==='done'?'green':j.state==='failed'?'red':runningJob(j)?'blue':'gray')}</div>
 ${mini?'':progress(j)}
 <div class="toolbar wrap">${runningJob(j)?action('取消','job-cancel','stop','compact danger'):mini?'':(j.state==='done'?action('查看结果','job-result','eye','compact'):'')+action('移除记录','job-forget','close','flat compact')}</div></div>`
}

export function operations(scope,w,{pathField,bindPaths}){
 const {dialog,view}=prompts(w)
 async function submit(work){
  const j=await start(scope,work)
  if(w.closed)return
  let complete=false
  await view(names[work.action],`<div class="stack"><strong class="selectable">${esc(j.source)}</strong><div class="stack job-live"></div>
   <div>${action('取消任务','abort-job','stop','compact danger')}</div>${hint('关闭后可在同步状态中查看任务和结果。')}</div>`,{
   ok:'转入后台',ready(form,dlg){
    const update=()=>{
     const next=fileJobs.get(j.id)
     if(!next){dlg.close();return}
     $('.job-live',form).innerHTML=progress(next)
     if(!runningJob(next)){
      if(next.state==='done'){complete=true;dlg.close()}
      else $('[data-act=abort-job]',form).hidden=true
     }
    }
    window.addEventListener('file-jobs',update)
    dlg.addEventListener('close',()=>window.removeEventListener('file-jobs',update),{once:true})
    $('[data-act=abort-job]',form).onclick=()=>attempt(()=>jobAction(j,'cancel'))
    update()
   }
  })
  if(complete&&!w.closed)await result(j)
 }
 async function result(j){
  const info=await request(scope,undefined,j.id),r=info.result
  if(!r||w.closed)return
  if(j.action==='preview')return unpack(info)
  if(j.action==='checksum'){
   const text=r.hashes.map(h=>h.value+'  '+h.path).join('\n')+'\n'
   const compared=r.hashes[0].match
   return view(info.format==='sha512'?'SHA-512':'SHA-256',`${compared==null?'':pill(compared?'校验一致':'校验值不一致',compared?'green':'red')}
    <pre class="output selectable digest-result">${esc(text)}</pre>
    <div class="toolbar">${action('复制清单','copy-digests','copy')}${action('导出清单','export-digests','download')}</div>`,{wide:true,ready(form){
     $('[data-act=copy-digests]',form).onclick=()=>attempt(()=>copyText(text))
     $('[data-act=export-digests]',form).onclick=()=>{
      const link=document.createElement('a')
      link.href=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'}))
      link.download=info.format+'sums.txt';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),3000)
     }
    }})
  }
  const size=j.action==='size'
  return view(names[j.action]+'完成',`<div class="stack"><strong class="selectable">${esc(j.to||j.source)}</strong>
   <dl class="kv"><dt>${size?'可读文件大小':j.action==='extract'?'已检查数据':'源文件大小'}</dt><dd>${bytes(r.bytes)} · ${r.bytes.toLocaleString()} 字节</dd>
   ${size?`<dt>已分配空间</dt><dd>${bytes(r.allocated||0)}</dd>`:''}
   <dt>文件 / 子目录</dt><dd>${r.files} / ${r.dirs}</dd><dt>完成时间</dt><dd>${date(info.finished)}</dd></dl>
   ${size?hint('仅统计可读项目。已分配空间依据文件系统报告，可能受稀疏文件、压缩和块共享影响。'):''}
   ${j.action==='pack'&&r.output?action('下载压缩包','download-result','download'):''}</div>`,{ready(form){
    const b=$('[data-act=download-result]',form)
    if(b)b.onclick=()=>downloadURL('/api/content?view='+scope+'&path='+pathURL(r.output.path)+'&etag='+pathURL(r.output.etag))
   }})
 }
 async function unpack(info){
  const members=info.result.members,selected=new Set()
  const src=info.ref,base=src.path.split('/').at(-1).replace(/\.(zip|tar\.gz|tgz|7z)$/i,'')||'解压内容'
  const choice=await dialog('压缩包预览',`<div class="stack">
    <div class="space-between wrap"><b>${members.length} 项 · ${bytes(info.result.bytes)}</b>${action('清除选择','clear-choice','close','compact')}</div>
    <input type="search" placeholder="筛选压缩包内容" aria-label="筛选压缩包内容">
    <div class="archive-list card"></div><div class="space-between"><small class="archive-count"></small><div class="toolbar">${action('上一页','prev','left','compact')}${action('下一页','next','right','compact')}</div></div>
    ${pathField('保存位置','target',parent(src.path))}${field('新建目录名称','name',base,'text','required')}
    ${hint('未选择时解压全部。选择目录时包含其下的文件。不会覆盖同名目录。')}</div>`,{
    wide:true,ok:'解压',ready(form){
     bindPaths(form)
     const search=$('input[type=search]',form),list=$('.archive-list',form)
     let page=0
     const draw=()=>{
      const filtered=members.filter(m=>m.name.toLowerCase().includes(search.value.toLowerCase()))
      list.innerHTML=filtered.slice(page*80,page*80+80).map(m=>`<label class="line">
        <input type="checkbox" value="${esc(m.name)}" ${selected.has(m.name)?'checked':''}><span class="grow">${esc(m.name)}</span><small>${m.dir?'目录':bytes(m.size)}</small></label>`).join('')||'<small>没有匹配项</small>'
      $('[data-act=prev]',form).disabled=page<1
      $('[data-act=next]',form).disabled=(page+1)*80>=filtered.length
      $('.archive-count',form).textContent=`第 ${page+1} 页 · 已选 ${selected.size} 项`
     }
     list.onchange=e=>{const c=e.target;if(c.checked)selected.add(c.value);else selected.delete(c.value);draw()}
     search.oninput=()=>{page=0;draw()}
     $('[data-act=prev]',form).onclick=()=>{page--;draw();list.scrollTop=0}
     $('[data-act=next]',form).onclick=()=>{page++;draw();list.scrollTop=0}
     $('[data-act=clear-choice]',form).onclick=()=>{selected.clear();draw()}
     draw()
    },submit(x){
     if(selected.size>512)throw Error('每次最多选择 512 项，可直接选择整个目录')
     return {action:'extract',items:[src],to:join(x.target,x.name),selection:[...selected]}
    }
   })
  if(choice)return submit(choice)
 }
 async function run(op,entries){
  const items=entries.map(({path,etag})=>({path,etag}))
  if(!items.length||items.length>128)throw Error('请选择 1 至 128 个项目')
  if(op==='size'||op==='preview')return submit({action:op,items})
  if(op==='checksum'){
   const choice=await dialog('计算文件校验值',`<p>${items.length} 个文件</p><label class="field"><span>算法</span><select name="format"><option value="sha256">SHA-256</option><option value="sha512">SHA-512</option></select></label>
    ${items.length===1?field('预期校验值（可留空）','expected','','text','autocomplete="off"'):''}`,{ok:'计算',submit:x=>{
     const expected=x.expected?.trim()||''
     if(expected&&(!/^[a-fA-F0-9]+$/.test(expected)||expected.length!==(x.format==='sha512'?128:64)))throw Error('请使用完整的十六进制校验值')
     return {action:op,items,format:x.format,expected}
    }})
   if(choice)return submit(choice)
   return
  }
  const total=entries.reduce((n,v)=>n+(v.dir?0:v.size),0)
  const q=await dialog('创建压缩包',`<div class="stack"><div class="space-between wrap"><b>已选 ${items.length} 项</b>${entries.some(v=>v.dir)?action('统计大小','estimate','info','compact'):bytes(total)}</div>
   ${pathField('保存位置','target',parent(items[0].path))}
   ${field('压缩包名称（自动添加扩展名）','name',items.length===1?entries[0].name:'归档','text','required')}
   <label class="field"><span>格式</span><select name="format"><option value="zip">ZIP</option><option value="tar.gz">TAR.GZ</option><option value="7z">7z</option></select></label>
   ${hint('最多 20,000 项、64 GiB 源文件。7z 临时空间与输出均使用目标存储池。同名目标不会被覆盖。')}</div>`,{
    ok:'压缩',ready(form){
     bindPaths(form)
     const b=$('[data-act=estimate]',form)
     if(b)b.onclick=()=>attempt(()=>submit({action:'size',items}))
    },submit:x=>({action:'pack',items,format:x.format,to:join(x.target,x.name+(x.name.toLowerCase().endsWith('.'+x.format)?'':'.'+x.format))})
   })
  if(q)return submit(q)
 }
 return {run,result}
}
