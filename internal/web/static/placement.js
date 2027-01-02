import {$,esc,prompts,hostAction,hostInfo,action,poolTitle,notice,pill,hint,field,select,api,empty} from './core.js'
import {mountList} from './pages.js'

const scopes={vm:'虚拟机',docker:'Docker',tools:'存储工具','addon:autotask':'AutoTask'}
const subdir={vm:'vm',docker:'docker',tools:'tools','addon:autotask':'addons/autotask'}
const label=n=>n?poolTitle(n):'未选择'
const target=(s,key)=>s.overrides?.[key]||s
const directory=(s,key)=>s.pool?'/srv/zslm-nas/'+s.pool+'/system/'+(key?subdir[key]||'apps/'+key.slice(4):''):''
const title=key=>scopes[key]||key.slice(4)

function options({appStorage:s,volumes=[]},key){
 const out={'':key?'跟随全局 · '+label(s.pool):'不设置默认池'}
 for(const v of volumes)if(v.mounted&&v.stage==='ready'&&!v.protection&&!v.identityIssue&&v.name!=='local')out[v.name]=label(v.name)
 const previous=key?s.overrides?.[key]?.pool:s.pool
 if(previous&&!Object.hasOwn(out,previous))out[previous]=label(previous)+'（不可用）'
 return out
}

export async function editPlacement(w,key,initial){
 const {dialog}=prompts(w),info=initial||await hostInfo('inventory'),s=info.appStorage
 if(w.closed)return false
 if(!s?.token)throw Error(s?.warning||'无法核对存储池')
 const before=s.overrides?.[key]?.pool||'',opts=options(info,key)
 const result=await dialog(title(key)+' · 数据位置',
  select('专属存储池','targetPool',opts,before)+
  `<small data-destination-preview class="selectable docker-ref"></small>`+
  hint(key==='docker'?'在 Docker 中启用目标库后才会切换。各池的镜像、容器和专属卷分别保留。':
   key==='tools'?'每个人的每种工具首次扫描时确定报告池。后续扫描和校验继续写入原池，清除个人记录后可重新分配。':
   key==='vm'?'影响新增虚拟盘。每块盘可单独指定，安装镜像副本跟随第一块盘。':
   '用于首次分配私有数据。已安装的应用、保留的数据和还原点继续使用原池。'),
  {ok:'保存位置',ready:form=>{
    const input=form.elements.targetPool
    function preview(){
     const pool=input.value||s.pool
     $('[data-destination-preview]',form).textContent=pool?directory({pool},key):'未选择全局池，无法自动分配'
    }
    input.onchange=preview;preview()
   },submit:async x=>{
    if(x.targetPool===before)return {same:true}
    await hostAction({op:'app-storage',action:key,name:x.targetPool,token:s.token})
    return {changed:true}
   }})
 if(!result)return false
 notice(result.same?'位置未更改':'数据位置已保存，已有数据保留在原池')
 return !!result.changed
}

export function placementView(w,reload){
 let section='defaults',page={},selected='',apps=[],error=''
 const nav={defaults:'全局与组件',apps:'商店应用',bindings:'实际位置'}
 const service=(s,key,name)=>{
  const choice=target(s,key),custom=s.overrides?.[key]
  return `<div class="space-between wrap" data-placement="${esc(key)}">
   <div class="stack-info grow"><strong>${esc(name||title(key))}</strong>
    <small class="selectable docker-ref">${esc(directory(choice,key)||(key==='vm'?'新建时逐盘选择':'需先选择存储池'))}</small>
   </div><div class="line wrap">${pill(custom?'专属':'全局',custom?'blue':'gray')}
    <span>${esc(label(choice.pool))}${choice.pool&&!choice.available?' · 不可用':''}</span>
    ${action('更改','set-scope','edit','compact','data-scope="'+esc(key)+'"'+(!s.token?' disabled':''))}</div></div>`
 }
 const html=info=>{
  const s=info.appStorage
  if(!s)return hint('无法读取应用数据设置，请刷新后重试。','warning')
  const tabs=`<div class="tabs">${Object.entries(nav).map(([key,name])=>`<button data-act="placement-tab" data-section="${key}" aria-pressed="${section===key}" class="${section===key?'active':''}">${name}</button>`).join('')}</div>`
  const list=section==='bindings'?`<h3>已分配的私有数据</h3><small>以下为私有数据所在目录。更改默认池不会搬移数据。虚拟磁盘文件可在「虚拟机 → 编辑硬件」查看。</small>${s.warning?hint(s.warning,'warning'):''}`:
   `<div class="space-between wrap"><strong>按应用指定位置</strong>${action('按应用标识添加','set-id','plus','compact')}</div>${error?hint(error,'warning'):''}`
  if(section!=='defaults')return tabs+`<section class="card stack">${list}<div class="stack app-bindings"></div></section>`
  return tabs+`<div class="stack">
   <section class="card stack">
    <div class="space-between wrap"><strong>全局存储池 · ${esc(label(s.pool))}</strong>${s.pool?(s.available?pill('可用','green'):pill('不可用','red')):''}</div>
    ${s.warning?hint(s.warning,'warning'):''}
    <div class="form-grid">${select('新应用数据位置','appPool',options(info,''),s.pool||'')}<div class="line">${action('保存默认位置','set-app-pool','check','primary',s.token?'':'disabled')}</div></div>
    <small class="selectable docker-ref">${esc(directory(s,'')||'请选择已挂载的存储池。未指定时不分配应用数据。')}</small>
   </section>
   <section class="card stack">${Object.keys(scopes).map(k=>service(s,k)).join('')}</section>
   ${hint('已有数据保留在原池。池离线或受保护时暂停使用。程序和管理配置保留在系统盘，私有数据不通过文件共享发布。')}
  </div>`
 }
 function mount(info){
  const el=$('.app-bindings',w.body),s=info.appStorage
  if(!el||!s)return
  const bound=section==='bindings',items=bound?s.bindings||[]:apps
  if(items.length===0){el.innerHTML=empty(bound?'暂无已分配数据':'暂无已登记的商店应用','storage');return}
  mountList(el,{items,label:'搜索应用或存储池',size:8,state:page,
   search:b=>[b.name,b.id,b.directory,label(bound?b.pool:target(s,b.id).pool)].join(' '),
   render:b=>bound?`<div class="space-between wrap"><div class="stack-info docker-ref"><strong>${esc(b.id)}</strong><small class="selectable docker-ref">${esc("/srv/zslm-nas/"+b.pool+"/"+b.directory+"/")}</small></div><span>${esc(label(b.pool))} ${b.available?'':pill('不可用','red')}</span></div>`:service(s,b.id,b.name)})
 }
 async function act(act,b,info){
  const s=info.appStorage
  if(act==='placement-tab'){
   const k=b.dataset.section
   if(k==='apps'){
    const entries=new Map()
    error=''
    for(const id of Object.keys(s?.overrides||{}))if(id.startsWith('app:'))entries.set(id,id.slice(4))
    try{
     const st=await api('shop')
     for(const {manifest:m} of [...st.catalog?.items||[],...st.packages||[]])entries.set('app:'+m.id,m.name+' · '+m.id)
    }catch(e){error=e.message}
    if(!b.isConnected||w.closed)return
    apps=[...entries].map(([id,name])=>({id,name}))
   }
   section=k;page={};w.body.scrollTop=0
   await reload()
  }
  if(act==='set-app-pool'){
   const name=$('select[name=appPool]',w.body).value
   if(name===(s.pool||''))return notice('位置未更改')
   await hostAction({op:'app-storage',name,token:s.token})
   await reload()
   notice('全局存储池已更新，已有数据未移动')
  }
  if(act==='set-id'){
   const v=await prompts(w).dialog('添加商店应用位置',field('签名清单中的应用标识','id','','text','required pattern="[a-z][a-z0-9\\-]{1,19}" maxlength="20" placeholder="pocket-notes"'),{ok:'下一步'})
   if(!v)return
   selected='app:'+v.id
   if(await editPlacement(w,selected,info)){
    if(!apps.some(x=>x.id===selected))apps.unshift({id:selected,name:v.id})
    await reload()
   }
  }
  if(act==='set-scope'&&await editPlacement(w,b.dataset.scope,info))await reload()
 }
 return {html,mount,act,get detailed(){return section==='bindings'}}
}
