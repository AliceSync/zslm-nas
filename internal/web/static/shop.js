import {prompts,$,$$,state,api,esc,pill,action,check,field,select,notice,openApp,empty,hint,bytes,loading,date,pre,localDownload,tile,parent,poolTitle} from './core.js'
import {pickGranted} from './files.js'
import {editPlacement} from './placement.js'
import {pageRows} from './pages.js'
import {permissionTitle,networkTitle,grantDetails,editGrant} from './grants.js'

const labels={discover:'发现',installed:'已安装',permissions:'权限',trust:'来源与信任'}
const roles={publisher:'发行者',catalog:'目录'}
const compact=(label,op,key='',kind='',user='')=>action(label,op,'','compact '+kind,`data-id="${esc(key)}" data-user="${esc(user)}"`)
const muted=v=>`<small class="selectable">${esc(v)}</small>`
const line=(label,value)=>`<div class="space-between wrap"><strong>${esc(label)}</strong>${muted(value)}</div>`
const item=(label,description,actions,tag='')=>`<section class="card stack shop-item"><div class="space-between wrap"><div class="line wrap"><strong>${esc(label)}</strong>${tag}</div><div class="toolbar wrap">${actions}</div></div>${description}</section>`
const onOff=(active)=>active?pill('已启用'):pill('已停止','gray')
const short=v=>String(v||'').slice(0,12)
const actualDate=unix=>date(new Date(unix*1000).toISOString())
const description=(p,added=[])=>{
 const m=p.manifest,r=m.resources
 return `<div class="stack shop-item"><strong>${esc(m.name+' · '+m.version)}</strong>${muted(m.summary)}${line('发行者',m.publisher)}${line('应用标识',m.id)}${line('兼容性',m.platform+' · 作死Nas ≥ '+m.minimum+' · 配置格式 '+m.schema)}
 ${line('资源上限',`内存 ${r.memoryMiB} MiB · CPU ${r.cpuPercent}% · ${r.tasks} 个任务`)}${line('配置上限',r.configKiB+' KiB / 用户')}${p.approval||p.installed||p.data?line('私有配置位置',p.location?.pool?poolTitle(p.location.pool)+' / system/apps/'+m.id:'未分配'):''}
 ${m.permissions.length?m.permissions.map(v=>`<div class="stack compact"><div class="line"><strong>${esc(permissionTitle[v.name])}</strong>${added.includes(v.name)?pill('新增','blue'):''}</div>${muted(v.reason)}</div>`).join(''):hint('无额外权限声明')}
 ${line('发行公钥',m.key)}${line('包 SHA-256',p.digest)}${p.notes?muted(p.notes):''}</div>`
}
function appCard(p,body,actions,status=''){
 const m=p.manifest
 return `<section class="card stack shop-item" data-filter="${esc((m.id+' '+m.name+' '+m.publisher+' '+m.version).toLowerCase())}">
  <div class="line">${tile('shop',44)}<div class="stack-info grow"><strong>${esc(m.name)}</strong>${muted(m.publisher+' · '+m.version)}</div>${status}</div>
  <span>${esc(m.summary)}</span>${body}<div class="toolbar wrap">${actions}</div>
 </section>`
}
function picker(title,name,accept){
 return `<label class="field"><span>${esc(title)}</span><input type="file" name="${name}" accept="${accept}" required></label>`
}

export async function shop(w){
 const {dialog,view}=prompts(w)
 let st,current,seq=0,busy=false,chosen,runner
 const send=(action,p,extra={},signal)=>api('shop',{action,id:p?.manifest.id,digest:p?.digest,token:st.token,revision:st.revision,...extra},{signal})
 const activeGrant=(p,user=state.me.user)=>st.instances.find(g=>g.app===p.manifest.id&&g.user===user&&g.enabled&&g.digest===p.digest)
 const blocked=k=>st.revokedKeys?.includes(st.fingerprints?.[k.public])
 const cards=list=>list.length?`${field('搜索','search','','search','placeholder="应用名、发行者、版本或标识"')}<div class="shop-grid">${list.join('')}</div><div data-none hidden>${empty('没有匹配的应用','shop')}</div>`:''
 const discover=()=>{
  const list=st.catalog?.items||[]
  const heading=item('在线目录',st.catalog?muted('序号 '+st.catalog.serial+' · 最近同步 '+date(st.cached)+' · 到期 '+actualDate(st.catalog.expires)):muted('配置经过签名的 HTTPS 目录，或从本机导入签名应用包。'),
   st.source.url?compact('同步目录','sync','','primary'):compact('配置信任来源','setup','','primary'),st.expired?pill('已过期','red'):st.catalog?pill('已验签'):'')
  return heading+(cards(list.map(p=>{
   const m=p.manifest,old=st.packages.find(v=>v.manifest.id===m.id)
   const trusted=st.keys.some(k=>k.role==='publisher'&&k.name===m.publisher&&k.public===m.key&&!blocked(k))
   const blockedPackage=st.revokedPackages?.includes(p.digest)
   const caption=!old||old.retained?'下载并核对':old.digest===p.digest?'修复安装':'选择版本'
   const button=!trusted||st.expired||blockedPackage?'':compact(caption,'online',p.digest,'primary')
   return appCard(p,muted(bytes(p.size)+' · 作死Nas ≥ '+m.minimum)+(p.notes?muted(p.notes):''),compact('详情','details',p.digest)+(st.manage?compact('数据位置','app-pool',m.id):'')+button,
    blockedPackage?pill('已吊销','red'):!trusted?pill('发行者未授权','gray'):m.version.includes('-rc.')?pill('候选版','blue'):'')
  }))||empty(st.source.url?'暂无已同步的应用':'尚未设置在线目录','shop','离线包同样需要独立信任发行者公钥。'))
 }
 const installed=()=>cards(st.packages.map(p=>{
  const id=p.manifest.id,btn=(label,op,kind)=>compact(label,op,id,kind)
  let buttons=btn('详情','package')
  if(p.active&&activeGrant(p))buttons=btn('打开','launchApp','primary')+buttons
  if(st.manage){
   buttons+=btn('数据位置','app-pool')
   if(p.retained)buttons+=btn('备份配置','backups')+btn('清除数据','purge','danger')
   else buttons+=btn('授权','assign')+btn(p.active?'停止':'启动',p.active?'stop':'start')+btn(p.auto?'取消自启':'开机启用','auto')+
    btn('配置与备份','backups')+(p.previous?btn('回退到 '+p.previous.manifest.version,'rollback'):'')+(st.demo?'':btn('卸载','uninstall','danger'))
  }
  const grants=st.instances.filter(g=>g.app===id&&g.enabled&&g.digest===p.digest)
  return appCard(p,(p.warning?hint(p.warning,'warning'):'')+(st.manage?muted(p.retained?'重新安装相同签名的包可恢复配置':`${grants.length} 个授权账户 · ${p.auto?'自动启用':'手动启用'} · ${date(p.installed,false)} 安装`):''),buttons,p.retained?pill('已保留数据','gray'):onOff(p.active))
 }))||empty(st.manage?'还没有安装应用':'还没有可使用的应用','shop',st.manage?'在发现页选择版本，或导入签名包。':'由管理员安装、启动并分配使用权限。')
 const grantList=()=>{
  const list=st.packages.filter(v=>!v.retained)
  if(!list.length)return empty('请先安装应用','shop')
  const valid=list.find(v=>v.manifest.id===chosen)||list[0]
  chosen=valid.manifest.id
  const rows=st.instances.filter(g=>g.app===chosen)
  return `<div class="space-between wrap">${select('应用','app',Object.fromEntries(list.map(v=>[v.manifest.id,v.manifest.name+' · '+v.manifest.version])),chosen)}${compact('分配用户','assign',chosen,'primary')}</div>`+
   '<div class="stack grant-users">'+(rows.map(g=>{
    const btn=(label,op,kind)=>compact(label,op,g.app,kind,g.user)
    const active=g.enabled&&g.digest===valid.digest
    return item(g.user,muted(`${g.directories?.length||0} 个目录 · ${networkTitle[g.network.mode]} · ${g.every?'每 '+g.every+' 分钟':'按需运行'}`),
     btn('编辑权限','assign')+(active?btn('实际权限','effective')+btn('撤销授权','disable','danger'):''),active?pill('已授权'):pill('已暂停','gray'))
   }).join('')||empty('未向任何用户授权','policy','应用安装后默认不能使用用户目录或访问网络。'))+'</div>'
 }
 const trust=()=>{
  const summary=item('目录来源',muted(st.source.url||'未配置，当前仅支持离线安装'),compact('服务分流','routes')+(st.demo?'':compact('设置地址','source')+(st.source.url?compact('移除来源','clear'):''))
   +(st.source.url?compact('同步','sync','','primary'):''))
  const keys=st.keys.map(k=>item(k.name,line('公钥',k.public)+line('SHA-256',st.fingerprints[k.public]),!blocked(k)&&!st.demo?compact('吊销','revoke',st.fingerprints[k.public],'danger'):'',blocked(k)?pill('已吊销','red'):pill(roles[k.role]))).join('')
  return summary+`<div class="space-between"><strong>信任公钥</strong>${st.demo?'':action('添加公钥','trust','plus','primary compact')}</div>`+
   hint('分别核对目录和发行者的 Ed25519 公钥。只从独立可信渠道获取公钥，请勿上传私钥。')+(keys||empty('还没有信任的公钥','shield'))+
   ((st.revokedKeys?.length||st.revokedPackages?.length)?item('已吊销记录',pre([...(st.revokedKeys||[]).map(v=>'密钥 '+v),...(st.revokedPackages||[]).map(v=>'包 '+v)].join('\n')),''):'')
 }
 function draw(){
  if(w.closed||!st)return
  const top=`<div class="section-title"><div><h2>${st.manage?'应用商店':'我的应用'}</h2>${muted(st.manage?'GNAPP 2 · '+st.packages.filter(p=>!p.retained).length+' 个应用':'仅展示已授权且正在运行的应用')}</div>
  <div class="toolbar wrap">${st.manage?action('日志','logs','log','compact'):''}${st.manage&&!st.demo?action('导入应用包','import','plus','primary'):''}</div></div>`
  const tabs=st.manage?`<div class="tabs">${Object.entries(labels).map(([k,name])=>`<button data-act="tab" data-tab="${k}" class="${current===k?'active':''}" aria-pressed="${current===k}">${name}</button>`).join('')}</div>`:''
  const status=st.demo?hint('演示环境仅运行内置便笺模拟，不会安装外来程序。'):''
  w.html(`<div class="page shop-view">${top}${tabs}<div class="stack">${status}${({discover,installed,permissions:grantList,trust})[current]()}</div></div>`)
  pageRows($('.grant-users',w.body),{label:'搜索授权用户',search:el=>el.textContent})
  const search=$('[name=search]',w.body)
  if(search)search.oninput=()=>{
   let visible=0
   for(const el of $$('[data-filter]',w.body)){
    el.hidden=!el.dataset.filter.includes(search.value.trim().toLowerCase())
    if(!el.hidden)visible++
   }
   $('[data-none]',w.body).hidden=visible>0
  }
  const choose=$('[name=app]',w.body)
  if(choose)choose.onchange=()=>{chosen=choose.value;draw()}
 }
 function apply(v,tab){
  st=v;runner=null
  for(const k of ['keys','packages','instances'])st[k]??=[]
  current=!st.manage?'installed':tab||current||(st.packages.length?'installed':'discover')
  draw()
 }
 async function refresh(){
  if(busy)return
  const n=++seq
  try{
   const r=await api('shop')
   if(n===seq&&!w.closed)apply(r)
  }catch(e){
   if(n===seq&&!w.closed)w.html(`<div class="page">${hint(e.message,'warning')}${action('重试','retry','refresh')}</div>`)
  }
 }
 async function review(r){
  const title=r.previousVersion?'版本变更 · '+r.previousVersion+' → '+r.manifest.version:'安装应用 · '+r.manifest.name
  const v=await dialog(title,description(r,r.added)+hint('签名已核对。预览有效至 '+date(r.expires)+'。升级时保留上一版配置，切换版本后需要重新授权。')+
   (r.candidate?check('接受候选版风险','candidate',false,'yes','required'):'')+check('已核对来源、版本和权限声明','ok',false,'yes','required'),
   {wide:true,ok:'安装并检查',progress:'正在隔离试启…',submit:x=>send('install',r,{candidate:!!x.candidate,approval:r.approval,accept:true})})
  if(v){apply(v,'installed');notice('已安装，请确认启用状态和用户授权')}
 }
 async function assign(p,user){
  if(!user){
   const x=await dialog('分配使用权限',select('使用者','user',Object.fromEntries(st.users.map(u=>[u,u+(activeGrant(p,u)?' · 已授权':'')])),state.me.user)+hint('同一应用的不同用户有各自的私有配置。'),{ok:'下一步'})
   if(!x)return
   user=x.user
  }
  const previous=st.instances.find(v=>v.app===p.manifest.id&&v.user===user)
  const res=await editGrant(w,{pkg:p,user,previous,homes:st.homes[user],save:grant=>send('grant',p,{grant})})
  if(res){chosen=p.manifest.id;apply(res,current);notice('授权已保存')}
 }
 async function backups(p){
  const list=st.instances.filter(v=>v.app===p.manifest.id)
  if(!list.length)return view('配置与备份',hint('还没有建立用户实例。'))
  const restore=!p.retained&&!p.active
  const item=await dialog('配置与备份',select('账户','user',Object.fromEntries(list.map(v=>[v.user,v.user])))+
   select('操作','op',{backup:'导出配置',...restore&&{restore:'恢复配置'}})+hint('配置备份可能包含私密内容，请妥善保管。恢复需要停止应用，并且版本、账户和应用完全匹配。'),{ok:'下一步'})
  if(!item)return
  if(item.op==='backup'){
   const data=await send('backup',p,{user:item.user})
   return localDownload('zslm-'+p.manifest.id+'-'+item.user+'.json',JSON.stringify(data))
  }
  const res=await dialog('恢复私有配置',picker('JSON 备份','backup','.json')+hint('替换 '+item.user+' 当前配置，原值将丢失。','warning'),{ok:'确认恢复',danger:true,submit:async(x)=>{
   if(x.backup.size>1024*1024)throw Error('备份超过 1 MiB')
   let value
   try{value=JSON.parse(await x.backup.text())}catch{throw Error('无效的 JSON 备份')}
   return send('restore',p,{user:item.user,accept:true,value})
  }})
  if(res)notice('已恢复私有配置')
 }
 async function run(p,button={action:'open'}){
  const g=activeGrant(p)
  if(!g)return
  const event={action:button.action,item:button.item,input:$('[name=appInput]',w.body)?.value||'',folder:runner?.folder||'',selected:runner?.selected||''}
  const r=await send('run',p,{event})
  if(w.closed)return
  runner={p,g,r,folder:event.folder,selected:event.selected}
  drawPage()
 }
 function drawPage(){
  const {p,g,r,folder,selected}=runner
  const m=p.manifest,page=r.page
  const buttons=(list=[],row='')=>list.map((b,i)=>compact(b.label,'event',String(i),'',row)).join('')
  const choices=Object.fromEntries([['','不提供文件'],...(g.directories||[]).map(d=>[d.path,d.path]),...folder?[[folder,folder]]:[]])
  const selector=g.directories?.length?`<div class="card stack"><div class="space-between wrap">${select('本次操作目录','folder',choices,folder)}${folder?compact('选择文件或子目录','browse'):''}</div>
    ${selected?`<div class="line wrap">${pill('选中 · '+selected,'blue')}${compact('取消选中','unselect')}</div>`:''}
    ${muted('选择后在下一次应用操作时提供所选内容。只向你授权的应用发送文件。')}</div>`:''
  // No app-supplied markup, URLs, handlers, selectors or icon names.
  w.html(`<div class="page shop-view"><div class="section-title"><div class="line">${action('返回','back','left','compact')}<h2>${esc(m.name)}</h2></div>${muted(m.publisher+' · '+m.version+' · 配置 '+bytes(r.used)+' / '+m.resources.configKiB+' KiB')}</div>
   <div class="stack">${selector}${r.saved?hint('已完成文件操作 · '+r.saved):''}
   <section class="card stack shop-item"><h3>${esc(page.title)}</h3>${page.text?`<div class="shop-text selectable">${esc(page.text)}</div>`:''}
   ${page.placeholder?`<label class="field"><span>${esc(page.placeholder)}</span><textarea rows="4" name="appInput" maxlength="8192"></textarea></label>`:''}
   <div class="toolbar wrap">${buttons(page.buttons)}</div></section>
   ${(page.rows||[]).map((row,i)=>item(row.title,muted(row.text),buttons(row.buttons,String(i)))).join('')}</div></div>`)
  const selectFolder=$('[name=folder]',w.body)
  if(selectFolder)selectFolder.onchange=()=>changeFolder(selectFolder.value)
 }
 function changeFolder(folder,selected=''){
  const value=$('[name=appInput]',w.body)?.value
  Object.assign(runner,{folder,selected})
  drawPage()
  if(value)$('[name=appInput]',w.body).value=value
 }
 async function browse(){
  const {p,g}=runner
  const dir=runner.folder,root=g.directories.find(d=>dir===d.path||dir.startsWith(d.path+'/'))?.path
  const allow=p.manifest.permissions.some(v=>v.name==='read')
  const entries=(folder,cursor,query,signal)=>send('browse',p,{event:{folder},cursor,query,foldersOnly:!allow},signal)
  const item=await pickGranted(w,root,dir,entries,{title:'选择授权范围内的文件',foldersOnly:!allow,
   accept:v=>(v.rights&2)&&v.size<=262144,
   help:allow?'可提交目录或不超过 256 KiB 的单个文件。':'此应用只能选择目录。'})
  if(!item||w.closed||runner?.g!==g)return
  if(item.dir)changeFolder(item.path)
  else changeFolder(parent(item.path),item.name)
 }
 async function sources(op,key){
  if(op==='routes')return openApp('system',{tab:'routes'})
  if(op==='setup'){current='trust';draw();return}
  let result
  if(op==='import'){
   const r=await dialog('离线导入',picker('已签名的 GNAPP v2 包','bundle','.gnapp')+hint('先在来源与信任中添加发行者。校验签名后还需审核权限。'),{ok:'核对签名',submit:({bundle})=>{
    if(bundle.size>24*1024*1024+12364)throw Error('应用包超过上限')
    return api('shop',bundle,{method:'PUT',raw:true,headers:{'Content-Type':'application/octet-stream','X-Store-Revision':st.token}})
   }})
   if(r)await review(r)
   return
  }
  if(op==='details'||op==='online'){
   const p=st.catalog.items.find(v=>v.digest===key)
   if(op==='details')return view('应用信息',description(p),{wide:true})
   const r=await dialog('版本与声明',description(p)+hint('仅下载并核对签名。你可以在下一步取消安装。'),{wide:true,ok:'下载并验签',progress:'正在下载…',submit:()=>send('online',p)})
   if(r)await review(r)
   return
  }
  if(op==='trust'){
   const v=await dialog('核对签名公钥',select('用途','role',roles)+field('名称','name','','text','required maxlength="96" placeholder="发行者名称应与清单完全相同"')+field('Ed25519 公钥 · Base64','public','','text','required maxlength="44" minlength="44" spellcheck="false"'),{ok:'查看指纹'})
   if(!v)return
   const f=await send('fingerprint',null,{trust:v})
   result=await dialog('确认信任 · '+v.name,line('用途',roles[v.role])+line('SHA-256',f.hash)+check('已通过独立渠道核对公钥指纹','accept',false,'yes','required'),{ok:'添加信任',submit:()=>send('trust',null,{accept:true,trust:v})})
  }else if(op==='revoke'){
   result=await dialog('永久吊销公钥',muted(key)+hint('由此密钥签发的应用将停止运行，关联的目录来源会被移除。吊销不能撤回。','warning')+check('确认吊销','agree',false,'yes','required'),{ok:'吊销',danger:true,submit:()=>send(op,null,{accept:true,digest:key})})
  }else if(op==='source'){
   const list=st.keys.filter(k=>k.role==='catalog'&&!blocked(k))
   if(!list.length)return view('需要目录签名公钥',hint('请先添加用途为目录的 Ed25519 公钥。'))
   result=await dialog('设置在线目录',field('HTTPS 地址','url',st.source.url,'url','required maxlength="420" placeholder="https://example.org/catalog.json"')+
    select('目录签名公钥','key',Object.fromEntries(list.map(k=>[k.public,k.name+' · '+short(st.fingerprints[k.public])])),st.source.key)+check('允许源地址解析到局域网','lan',st.source.lan)+hint('目录与应用包位于同一 HTTPS 源。更改地址会清空上次目录缓存。'),
    {ok:'保存来源',submit:x=>send('source',null,{source:{url:x.url.trim(),key:x.key,lan:!!x.lan},accept:true})})
  }else if(op==='clear'){
   result=await dialog('移除目录来源',hint('清除来源和目录缓存，保留已安装应用与吊销记录。'),{ok:'移除',danger:true,submit:()=>send('source',null,{source:{},accept:true})})
  }else if(op==='sync'){
   result=await dialog('同步应用目录',muted(st.source.url)+hint('核对签名、序号与有效期。已吊销的应用将停止使用。'),{ok:'同步',submit:()=>send('sync')})
  }
  if(result){apply(result,op==='sync'?'discover':current);notice('已更新来源与信任状态')}
 }
 w.refresh=refresh
 w.act=async(op,b)=>{
  if(busy)return
  if(op==='retry')return refresh()
  if(!st)return
  if(op==='tab'){current=b.dataset.tab;draw();return}
  if(op==='logs')return openApp('events')
  if(op==='app-pool')return editPlacement(w,'app:'+b.dataset.id)
  ++seq;busy=true
  const key=b.dataset.id,user=b.dataset.user
  try{
   if(runner){
    if(op==='back'){runner=null;draw();return}
    if(op==='browse')return await browse()
    if(op==='unselect')return changeFolder(runner.folder)
    if(op==='event'){
     const parent=user===''?runner.r.page:runner.r.page.rows[+user]
     return await run(runner.p,{action:parent.buttons[+key].action,item:parent.item})
    }
    return
   }
   const p=st.packages.find(v=>v.manifest.id===key)
   if(!p)return await sources(op,key)
   if(op==='launchApp')return await run(p)
   if(op==='package')return await view('应用详情',description(p),{wide:true})
   if(op==='assign')return await assign(p,user)
   if(op==='backups')return await backups(p)
   const g=activeGrant(p,user)
   if(op==='effective')return await view('实际权限 · '+user,grantDetails(g,await send('effective',p,{user}))+hint('具体文件仍按账户权限逐项校验，授权根目录不允许移除。'))
   let result
   if(op==='disable'){
    result=await dialog('撤销授权 · '+user,hint('取消正在进行的请求，清空目录和网络授权，保留私有配置。已经导出的数据无法收回。','warning'),{ok:'撤销',danger:true,submit:()=>send('grant',p,{grant:{...g,enabled:false}})})
   }else if(op==='auto'||op==='start'){
    result=await send(op,p,{auto:!p.auto})
   }else{
    const [label,message]={
     stop:['停止应用','停止接收新任务并中断当前操作。开机启用设置会保留。'],
     uninstall:['卸载应用','删除程序和旧版快照，保留当前用户配置。重新安装后需要授权。'],
     purge:['清除数据','永久删除所有用户的私有配置和授权记录，无法撤回。已导出到存储池的文件保留。'],
     rollback:['切换到保留版本','同时切换到该版本的配置快照。用户需重新授权。']
    }[op]
    const candidate=op==='rollback'&&p.previous.manifest.version.includes('-rc.')
    result=await dialog(label+' · '+p.manifest.name,(op==='rollback'?description(p.previous):'')+hint(message,'warning')+
     (candidate?check('接受候选版风险','candidate',false,'yes','required'):'')+(op==='purge'?check('确认永久删除','agree',false,'yes','required'):''),
     {ok:label,danger:true,submit:x=>send(op,p,{accept:true,candidate:!!x.candidate})})
   }
   if(result){apply(result);notice('应用状态已更新')}
  }finally{busy=false}
 }
 w.html(loading())
 await refresh()
}
