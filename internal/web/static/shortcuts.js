import {$,admin,api,apps,attempt,esc,humanPath,icon,menuItem,notice,openApp,popup,state,tile} from './core.js'

const locations={desktop:'桌面',dock:'Dock'}
export let pins={desktop:[],dock:[]}
let loading,busy=false,ended=false
const same=(a,b)=>a.app===b.app&&a.path===b.path
const has=(place,p)=>pins[place].some(x=>same(x,p))
const valid=p=>p.app==='trash'||p.app==='sync'||p.app==='autotask'&&admin()||apps().some(a=>a.id===p.app)
const appName=p=>p.app==='trash'?'回收站':state.apps.get(p.app)?.title||''
export const pinTitle=p=>p.path?humanPath(p.path):appName(p)
export const pinDetails=p=>p.path?appName(p)+' · '+p.path:appName(p)
export const pinGlyph=p=>p.path?(p.app==='files'?'folder':'folderAdmin'):p.app
export function followPin(p){
 if(!valid(p)||ended)return
 return openApp(p.app,p.path?{path:p.path}:undefined)
}
function apply(data){
 if(ended)return
 pins={token:data.token,desktop:data.desktop.filter(valid),dock:data.dock.filter(valid)}
 document.dispatchEvent(new Event('shortcutschange'))
}
export function loadPins(){
 if(loading)return loading
 loading=api('shortcuts',undefined,{background:true,signal:AbortSignal.timeout(8000)}).then(apply).finally(()=>{loading=null})
 return loading
}
export function observePins(tag){
 if(tag&&!busy&&!ended&&tag!==pins.token){
  // Drop stale path labels before a refresh can fail or time out.
  if(pins.token&&[...pins.desktop,...pins.dock].some(p=>p.path)){
   apply({desktop:pins.desktop.filter(p=>!p.path),dock:pins.dock.filter(p=>!p.path)})
  }
  loadPins().catch(()=>{})
 }
}
addEventListener('sessionending',()=>{
 ended=true
 pins={desktop:[],dock:[]}
 $('#desktop').hidden=true
 $('#shortcuts').replaceChildren()
 $('#dock').replaceChildren()
 $('#popup').replaceChildren()
})
async function mutate(place,action,item,index=0){
 if(busy||ended)return
 busy=true
 try{
  if(loading)await loading
  if(!pins.token)await loadPins()
  const next=await api('shortcuts',{token:pins.token,place,action,item,index})
  apply(next)
  const name=locations[place]
  if(action!=='move')notice(action==='reset'?name+' 已恢复默认布局':action==='add'?'已添加到'+name:'已从'+name+'移除快捷方式')
 }catch(e){
  if(e.status===409||e.status===403||e.status===404)await loadPins().catch(()=>{})
  throw e
 }finally{busy=false}
}
export function pinItems(p){
 return Object.entries(locations).map(([key,label])=>{
  const remove=has(key,p)
  return menuItem((remove?'unpin-':'pin-')+key,remove?'minus':'plus',remove?'从'+label+'移除':'添加到'+label)
 }).join('')
}
export function pinCommand(cmd,p){
 const [action,key]=cmd.split('-')
 if(valid(p)&&Object.hasOwn(locations,key)&&['pin','unpin'].includes(action))return mutate(key,action==='pin'?'add':'remove',p)
}
export function shortcutMenu(anchor,p,place){
 if(!valid(p))return
 const at=place?pins[place].findIndex(x=>same(x,p)):-1
 const earlier=at>0?menuItem('earlier','up','向前移动'):''
 const later=at>=0&&at<pins[place].length-1?menuItem('later','down','向后移动'):''
 popup(`<div class="pin-caption">${esc(pinDetails(p))}</div>`+
   menuItem('open',p.path?'folder':'grid','打开')+'<hr>'+pinItems(p)+earlier+later+'<hr>'+menuItem('manage','settings','管理快捷方式'),anchor,act=>{
   if(act==='open')return followPin(p)
   if(act==='manage')return openApp('settings',{tab:'shortcuts',place})
   if(act==='earlier'||act==='later')return mutate(place,'move',p,at+(act==='earlier'?-1:1))
   return pinCommand(act,p)
 },'pin-popup')
}
const control=(id,glyph,name,disabled=false)=>`<button class="tool" type="button" data-pin-command="${id}" title="${name}" aria-label="${name}" ${disabled?'disabled':''}>${icon(glyph,16)}</button>`
export function shortcutEditor(root,initial){
 let place=initial==='dock'?'dock':'desktop'
 const draw=()=>{
  if(ended||!root.isConnected)return
  const list=pins[place],avail=[...apps().map(x=>({app:x.id})),{app:'trash'}].filter(x=>!has(place,x))
  const pos=$('.pin-list',root)?.scrollTop||0
  root.innerHTML=`<div class="stack shortcut-form">
   <div class="space-between wrap"><div class="tabs">${Object.entries(locations).map(([id,title])=>`<button type="button" class="${id===place?'active':''}" data-pin-place="${id}" aria-pressed="${id===place}">${title} · ${pins[id].length}</button>`).join('')}</div>
    <button type="button" class="btn compact" data-pin-command="reset">${icon('restore',14)}恢复默认</button></div>
   <div class="card stack">
    <div class="line"><select aria-label="可添加的应用" name="pin" ${avail.length?'':'disabled'}>${avail.map(p=>`<option value="${p.app}">${esc(appName(p))}</option>`).join('')||'<option>已添加全部应用</option>'}</select>
     <button type="button" class="btn primary" data-pin-command="add" ${avail.length&&list.length<24?'':'disabled'}>${icon('plus',16)}添加到${locations[place]}</button></div>
    <small>文件夹可在“我的文件”或“文件管理”的目录菜单中添加。移除快捷方式不影响原文件。</small>
    ${place==='desktop'&&document.body.classList.contains('no-shortcuts')?'<button type="button" class="text" data-pin-command="show">桌面图标已隐藏，前往外观设置</button>':''}
    <div class="pin-list">${list.map((p,i)=>`<div class="pin-row" data-index="${i}">
     <button type="button" data-pin-command="open" title="${esc(pinDetails(p))}">${tile(pinGlyph(p),34)}<span class="stack-info"><strong>${esc(pinTitle(p))}</strong><small>${p.path?esc(pinDetails(p)):p.app==='trash'?'我的文件 · 回收站':'应用'}</small></span></button>
     ${control('earlier','up','向前移动',i===0)}${control('later','down','向后移动',i===list.length-1)}${control('remove','minus','移除快捷方式')}</div>`).join('')||'<div class="empty">尚未添加快捷方式</div>'}</div>
   </div>
  </div>`
  $('.pin-list',root).scrollTop=pos
  root.onclick=ev=>attempt(async()=>{
    const b=ev.target.closest('button')
    if(!b||busy)return
    if(b.dataset.pinPlace){place=b.dataset.pinPlace;draw();return}
    const act=b.dataset.pinCommand
    if(act==='show')return openApp('settings',{tab:'desktop'})
    if(act==='add')return mutate(place,'add',{app:$('[name=pin]',root).value})
    if(act==='reset')return mutate(place,'reset')
    const i=Number(b.closest('[data-index]')?.dataset.index),item=list[i]
    if(!item)return
    if(act==='open')return followPin(item)
    if(act==='remove')return mutate(place,'remove',item)
    if(act==='earlier'||act==='later'){
     const target=i+(act==='earlier'?-1:1)
     await mutate(place,'move',item,target)
     const row=$('[data-index="'+target+'"]',root)
     if(row){row.scrollIntoView({block:'nearest'});$('[data-pin-command="'+act+'"]:enabled',row)?.focus()}
    }
  })
 }
 document.addEventListener('shortcutschange',draw)
 draw()
 return ()=>document.removeEventListener('shortcutschange',draw)
}
