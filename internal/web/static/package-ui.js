import { $,state,esc,action,badge,field,select,check,date,localDownload,hint,notice,loading } from './core.js'

import {pageNumber} from './pages.js'

const origins={direct:'主动安装',driver:'驱动与固件',dependency:'随附依赖',system:'系统更新'}
const native=name=>name.replace(/:amd64$/,'')
const selectable=p=>p.version&&/^[a-z0-9][a-z0-9.+-]{0,157}[a-z0-9+]$/.test(native(p.name))&&!['zslm-nas','zslm-nas-server'].includes(native(p.name))

// A selection belongs to one inventory, including across pages and filters.
// Never work from a stale DOM or a partially loaded package list.
export function packageList(w){
 let cache,query='',filter='managed',page=0
 const picked=new Set()
 const set=inv=>{cache=inv;picked.clear()}
 const html=()=>cache===undefined?loading():'<section class="card stack package-inventory"></section>'
 const bind=(locked)=>{
  const body=$('.package-inventory',w.body)
  if(!body)return
  const install=action('安装软件包','newPackage','plus','compact primary',locked)
  if(!cache){
   body.innerHTML=hint('无法读取 dpkg 清单，请检查日志后重新读取。','warning')+
    `<div class="toolbar wrap">${action('重新读取','reload','refresh','compact')}${install}</div>`
   return
  }
  const {items,baseline,kernel,managed={}}=cache
  const status=p=>!baseline?'now':!p.initial?'new':!p.version?'removed':p.version===p.initial?'same':'changed'
  const changed=p=>['new','removed','changed'].includes(status(p))
  const count=items.filter(p=>p.version).length
  const options={managed:'本机受管',direct:'主动安装',dependency:'随附依赖',driver:'驱动与固件',system:'系统更新引入',all:'全部软件包',
   ...baseline?{diff:'对比初装清单',changed:'版本变化',new:'新安装',removed:'已移除'}:{}}
  if(!Object.hasOwn(options,filter))filter='managed'
  body.innerHTML=`<div class="space-between wrap">
   <div class="stack-info"><b>已安装 ${count} 个软件包</b><small class="selectable">内核 ${esc(kernel||'未识别')}</small></div>
   <div class="toolbar wrap">${action('导出清单','saveInventory','download','compact')}
    ${install}</div></div>
   <div class="line wrap"><div class="grow">${field('搜索','keyword',query,'search','placeholder="包名或版本" autocomplete="off"')}</div>
   ${select('筛选范围','which',options,filter)}</div>
   <div class="toolbar wrap package-selection"></div>
   <div class="os-packages inventory-rows selectable" aria-live="polite"></div>
   <div class="space-between wrap"><small class="inventory-total"></small><span data-jump hidden></span><div class="toolbar">${action('上一页','earlier','','compact')}${action('下一页','later','','compact')}</div></div>
   <small>本机受管包括从网页安装的软件包及其依赖。卸载保留配置文件，不自动移除依赖。系统基础包和使用中的组件受保护。</small>`
  const find=s=>$(s,body),button=id=>find(`[data-act="${id}"]`)
  const selection=()=>{
   const area=find('.package-selection')
   area.hidden=!picked.size
   const allowRemove=[...picked].every(n=>managed[n]&&!managed[n].protected)
   area.innerHTML=picked.size?badge('已选 '+picked.size+' / 32','blue')+
    action('更新所选','packageUpdate','refresh','compact',locked)+action('卸载所选','packageRemove','trash','compact danger',allowRemove?locked:'disabled title="请仅选择可卸载的受管包"')+
    action('清空选择','packageClear','','compact flat'):''
  }
  const render=()=>{
   const key=query.trim().toLowerCase()
   const rows=items.filter(p=>{
    const r=managed[p.name]
    return (filter==='all'||(filter==='managed'?!!r:filter==='diff'?changed(p):status(p)===filter||r?.origin===filter))&&
     [p.name,p.initial,p.version,r?.origin&&origins[r.origin]].some(v=>v?.toLowerCase().includes(key))
   })
   const size=24,pages=Math.max(1,Math.ceil(rows.length/size))
   page=Math.max(0,Math.min(pages-1,page))
   const area=find('.inventory-rows')
   area.innerHTML=rows.slice(page*size,(page+1)*size).map(p=>{
    const r=managed[p.name],allowed=selectable(p)
    const title=allowed?check(p.name,'package',picked.has(p.name),p.name,locked):' <b>'+esc(p.name)+'</b>'
    const build=p.name==='zslm-nas'&&state.me.build?.id?' · 正在运行的构建 '+state.me.build.id:''
    const version=(status(p)==='changed'?p.initial+' → '+p.version:p.version||p.initial)+build
    return `<div class="space-between wrap package-row">
     <div class="stack-info grow">${title}<small class="selectable">${esc(version)}${r?.installed?' · '+date(r.installed):''}</small>
     ${r?.protected?' <small>'+esc(r.protected)+'</small>':''}</div>
     <div class="line wrap">${r?badge(origins[r.origin]||'受管','blue'):changed(p)?badge(options[status(p)],status(p)==='removed'?'red':'gray'):''}
     ${allowed?action('更新','packageUpdate','','compact',`data-name="${esc(p.name)}" ${locked}`):''}
     ${r&&allowed&&!r.protected?action('卸载','packageRemove','','compact danger',`data-name="${esc(p.name)}" ${locked}`):''}</div></div>`
   }).join('')||'<small>'+(filter==='managed'&&!key?'还没有通过管理页面安装的软件包。切换到「全部软件包」查看初装内容。':'没有匹配的软件包')+'</small>'
   area.scrollTop=0
   find('.inventory-total').textContent=`共 ${rows.length} 项 · ${page+1} / ${pages} 页`
   pageNumber(find('[data-jump]'),page*size,size,rows.length,start=>{page=start/size;render()})
   button('earlier').disabled=!page
   button('later').disabled=page+1>=pages
   selection()
  }
  find('.inventory-rows').onchange=e=>{
   const el=e.target
   if(el.name!=='package')return
   if(el.checked&&picked.size>=32){el.checked=false;return notice('每次最多选择 32 个包',true)}
   if(el.checked)picked.add(el.value)
   else picked.delete(el.value)
   selection()
  }
  const input=find('[name=keyword]')
  input.oninput=e=>{if(!e.isComposing){query=input.value;page=0;render()}}
  input.oncompositionend=()=>{query=input.value;page=0;render()}
  find('[name=which]').onchange=e=>{filter=e.target.value;page=0;render()}
  button('earlier').onclick=()=>{page--;render()}
  button('later').onclick=()=>{page++;render()}
  button('saveInventory').onclick=()=>localDownload('zslm-nas-packages.json',JSON.stringify(cache,null,2))
  find('.package-selection').onclick=e=>{
   if(e.target.closest('[data-act=packageClear]')){picked.clear();render()}
  }
  render()
 }
 return {html,bind,set,names:b=>(b.dataset.name?[b.dataset.name]:[...picked]).map(native)}
}
