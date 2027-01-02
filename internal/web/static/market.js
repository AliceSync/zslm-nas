import {$,$$,state,admin,demo,api,icon,tile,esc,action,tool,badge,pill,hint,field,select,date,check,dialog,view,empty,register,openApp,notice,join,bytes,pathURL,localDownload} from './core.js'
import {pathField,bindPaths,picker,mediaType,playFromListing} from './files.js'

import {pageRows} from './pages.js'

const rootDir='/var/lib/zslm-nas-agent/apps'
const accessModes={none:'禁止访问个人数据',read:'只读',write:'读取和写入'}
const privateAccess=mode=>select('每位用户的应用数据','private',accessModes,mode||'none')
const appLocation=v=>{
 const l=v.location||{}
 return (l.volume?'/srv/zslm-nas/'+l.volume+'/app-data':rootDir+'/data')+'/'+v.id+'/'+(l.folder||'default')+'/'+(l.generation||'initial')
}
const storageInfo=v=>mono('程序 · 固定在系统盘',rootDir+'/programs/'+v.id)+mono('配置 · 按用户隔离',rootDir+'/config/'+v.id)+mono('个人数据',appLocation(v))
async function moveData(v,revision){
 const loc=v.location||{},targets={'':'系统盘'}
 for(const p of state.overview?.volumes||[])if(p.name!=='local')targets[p.name]=p.name
 if(loc.volume&&!targets[loc.volume])throw Error('当前数据卷未就绪，请先检查挂载和磁盘健康')
 return dialog('迁移个人数据 · '+v.name,storageInfo(v)+
  select('目标存储池','volume',targets,loc.volume||'')+
  field('数据子目录（可选）','folder',loc.folder||'','text','pattern="[a-z][a-z0-9_\\-]{0,30}" placeholder="default"')+
  hint('请先停用应用并备份。只移动本应用的个人数据，校验完成后再切换目录。目标目录由主机创建并独占，程序和配置仍留在系统盘。','warning'),
  {wide:true,ok:'迁移数据',submit:x=>cmd('move-data',{id:v.id,digest:v.installed.digest,revision,location:{volume:x.volume,folder:x.folder,generation:loc.generation}})})
}
const permissions={list:'列出文件',read:'读取选中文本',create:'新建报告',background:'定时服务'}
const intervals={0:'关闭',15:'每 15 分钟',60:'每小时',360:'每 6 小时',1440:'每 24 小时'}
const labels=p=>p.permissions?.length?p.permissions.map(x=>badge(permissions[x]||x,'gray')).join(''):badge('无磁盘权限','green')
const details=p=>`<div class="line">${tile('gn-'+p.id,48)}<div class="stack-info grow"><strong>${esc(p.name)} · ${esc(p.version)}</strong><small>${esc(p.id)} · ${esc(p.publisher)}</small></div></div>
 <p>${esc(p.summary)}</p><div class="line wrap">${labels(p)}</div>
 <div class="mono-note"><small>Linux amd64 · ${bytes(p.bytes)} · 程序 SHA-256</small><code>${esc(p.sha256)}</code></div>`
const cmd=(action,options)=>api('store',{action,...options})
const guard=phrase=>field('请输入 '+phrase,'confirm','','text','required spellcheck="false"')
const mono=(tag,data)=>`<div class="mono-note"><small>${esc(tag)}</small><code>${esc(data)}</code></div>`

let refresh=0
export async function refreshApps(data){
 const n=++refresh
 data=data||await api('store',undefined,{background:true})
 if(n!==refresh)return
 const wanted=new Set()
 for(const entry of data.apps){
  const p=entry.installed
  if(!p||!entry.enabled||!data.grants[entry.id])continue
  const id='gn-'+p.id
  wanted.add(id)
  if(state.apps.get(id)?.digest!==p.digest)state.windows.get(id)?.close()
  register(id,p.name,[700,575],w=>run(w,p))
  state.apps.get(id).digest=p.digest
 }
 for(const id of [...state.apps.keys()]){
  if(!id.startsWith('gn-')||wanted.has(id))continue
  state.windows.get(id)?.close()
  state.apps.delete(id)
 }
}
async function run(w,p){
 let grant,folder='',selected='',busy=false,links=[],tracks=[]
 const allowedRead=()=>!!grant?.read
 const allowedList=()=>!!grant?.source
 function buttons(btns=[],item=''){
  return btns.filter(b=>b.action!=='export'||grant.output).map(b=>{
   links.push({action:b.action,item})
   return action(b.label,'perform','','compact '+(b.action==='add'?'primary':b.action==='remove'?'flat':''),`data-link="${links.length-1}"`)
  }).join('')
 }
 function draw(page){
  tracks=(page.tracks||[]).filter(mediaType)
  const indices=new Map(tracks.map((t,i)=>[t.name,i]))
  const ref=row=>{
   if(!row.media)return ''
   const i=indices.get(row.media)
   if(i===undefined)return '<small>当前文件不可播放</small>'
   return action('打开 '+tracks[i].name,'playTrack',mediaType(tracks[i])==='picture'?'picture':'play','compact track-name',`data-track="${i}"`)
  }
  const meter=row=>Number.isInteger(row.percent)?`<progress class="app-meter" max="100" value="${row.percent}" aria-label="${esc(row.title)}"></progress>`:''
  links=[]
  const access=allowedList()?`<div class="card stack compact">
   <div class="space-between wrap"><span>${esc(folder)}</span>${action('切换目录','path','folder','compact')}</div>
   ${allowedRead()?`<div class="space-between wrap"><small>${selected?esc(selected):'当前没有共享文件内容'}</small><div class="toolbar">${selected?action('取消选择','clear','','compact'):''}${action('选择文件','select','file','compact')}</div></div>`:''}</div>`:''
  w.html(`<div class="page app-view">
   <div class="line">${tile('gn-'+p.id,50)}<div class="grow"><h2>${esc(page.title||p.name)}</h2><small>${esc(p.publisher)} · ${esc(p.version)} · ${esc(state.me.user)}</small></div>${badge('隔离运行','green')}</div>
   <div class="app-text">${esc(page.summary)}</div>${access}
   ${page.hint?`<textarea rows="4" name="input" maxlength="4096" placeholder="${esc(page.hint)}" aria-label="应用输入" autocomplete="off"></textarea>`:''}
   <div class="toolbar">${buttons(page.actions)}</div>
   <div class="stack">${(page.rows||[]).map(r=>`<div class="card stack compact"><div class="space-between wrap"><strong>${esc(r.title)}</strong><div class="toolbar">${buttons(r.actions,r.id)}</div></div>${meter(r)}${r.body?`<div class="app-text">${esc(r.body)}</div>`:''}${ref(r)}</div>`).join('')}</div>
   <small>通过应用商店授予权限。请勿在应用输入框中填写密码或密钥。</small></div>`)
 }
 async function call(act='open',item=''){
  if(busy||w.closed)return
  busy=true
  try{
   const input=$('[name=input]',w.body)?.value||''
   if(act==='remove'&&!await dialog('删除这条记录？',hint('删除后无法在文件回收站中恢复。','warning'),{ok:'删除',danger:true}))return
   let output=''
   if(act==='export'){
    const x=await dialog('新建导出文件',mono('保存位置',grant.output)+field('纯文本文件名','file',p.id+'-'+Date.now()+'.txt','text','required pattern=".+\\.txt"'),{ok:'导出'})
    if(!x)return
    output=join(grant.output,x.file)
   }
   const page=await api('apps',{id:p.id,digest:p.digest,action:act,input,item,source:folder,selected,output})
   draw(page)
   if(output)notice('已创建 '+output)
  }finally{busy=false}
 }
 w.refresh=async()=>{
  const info=await api('store')
  grant=info.grants[p.id]
  if(grant?.digest!==p.digest)throw Error('应用已停用或授权变更')
  folder=grant.source||'';selected=''
  await call()
 }
 w.act=async(act,b)=>{
  if(busy)return
  if(act==='playTrack')return playFromListing(tracks,Number(b.dataset.track))
  if(act==='perform'){
   const hit=links[Number(b.dataset.link)]
   if(hit)await call(hit.action,hit.item)
  }
  if(act==='clear'){selected='';await call()}
  if(act==='select'||act==='path'){
   const result=await picker(act==='select'?'any':'dir',folder)
   if(!result)return
   if(result!==grant.source&&!result.startsWith(grant.source+'/'))throw Error('请在授权目录中选择')
   if(act==='select'){
    const ok=await dialog('共享这个文件给应用？',mono('选中的文件',result)+hint('应用将收到这个文件的内容，最大 256 KiB。只向你信任的应用共享文件。','warning'),{ok:'允许读取'})
    if(!ok)return
    selected=result
   }else{folder=result;selected=''}
   await call()
  }
 }
 await w.refresh()
}

async function packImport(info){
 const selected=await dialog('导入 .gnapp 包',
  `<label class="field"><span>从此电脑上传到 /local</span><input type="file" accept=".gnapp" name="package"></label>`+
  pathField('或选择 NAS 上已有的包','path','','any',false)+field('预期包 SHA-256（可选）','expected','','text','maxlength="64" pattern="[0-9a-fA-F]{64}" placeholder="从独立可信渠道取得的 64 位摘要" autocomplete="off"')+hint('先验证包格式、签名和摘要。此步骤不会安装或启动程序。上传的文件保留在本地存储，不覆盖同名文件。'),{
   ready:bindPaths,ok:'验证应用包',progress:'读取并验证…',submit:async(x,data)=>{
    let path=x.path
    const digest=(x.expected||'').trim().toLowerCase()
    if(digest&&!/^[a-f0-9]{64}$/.test(digest))throw Error('请输入完整的 SHA-256')
    const f=data.get('package')
    if(f?.name){
     if(!f.name.endsWith('.gnapp')||f.size>32*1024*1024+8300)throw Error('请选择有效的 .gnapp 文件')
     if(digest){
      const sum=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await f.arrayBuffer())),octet=>octet.toString(16).padStart(2,'0')).join('')
      if(sum!==digest)throw Error('文件与预期的 SHA-256 不一致，未上传')
     }
     path=join('/local',f.name)
     await api('files?path='+pathURL(path),f,{method:'PUT',raw:true})
    }
    if(!path)throw Error('请选择应用包')
    return {...await cmd('inspect',{path,digest}),path,checked:!!digest}
   }
  })
 if(!selected)return
 const p=selected.package,fp=selected.fingerprint
 if(info.suspended?.includes(fp))throw Error('该发行者已隔离。请在发行者页面核实后处理。')
 if(!info.keys?.[fp]){
  const ok=await dialog('核实发行者',details(p)+mono('Ed25519 公钥指纹 · SHA-256',fp)+
   hint('签名只验证包与密钥的关系。请先从独立可信渠道核对完整指纹。信任后，此密钥可以向本机商店提交其他应用，新程序仍需手动安装。','warning')+
   guard('TRUST '+fp),{wide:true,ok:'信任发行者',submit:x=>cmd('trust',{key:p.key,confirm:x.confirm})})
  if(!ok)return
 }
 await dialog('添加到本机商店',details(p)+mono('应用包 SHA-256',selected.digest)+hint(selected.checked?'签名和预期摘要均匹配。导入后仍需手动安装和启用。':'签名已验证。请先从独立可信渠道核对包摘要，再导入。'),{
  wide:true,ok:'导入',submit:x=>cmd('import',{path:selected.path,digest:selected.digest})
 })
}

async function authorize(p,g,revision){
 const policy=await api('policy?view=subjects')
 const supports=k=>p.permissions?.includes(k)
 const users=policy.users.filter(u=>u.role!=='admin')
 const accounts={'':'未选择',...Object.fromEntries(users.filter(u=>u.role==='member'&&!u.disabled).map(u=>[u.name,u.name]))}
 const schedule=supports('background')?select('定时服务','every',intervals,String(g.every||0))+select('以普通用户身份运行','runAs',accounts,g.runAs||'')+hint('必须在上方单独勾选运行用户。应用启用后首次任务会在约 30 秒内开始。定时服务最多获取当前层 256 项文件信息，不会收到文件内容或写入文件夹。结果保存在运行用户的应用数据中。'):''
 const root=`<div class="stack compact"><strong>允许使用的用户</strong><div class="os-options">${users.map(u=>check(u.name+(u.disabled?' · 已停用':''),'user',g.users?.includes(u.name),u.name)).join('')||'<small>暂无用户</small>'}</div>
 <strong>允许使用的用户组</strong><div class="os-options">${(policy.groups||[]).map(t=>check(t,'group',g.groups?.includes(t),t)).join('')||'<small>暂无用户组</small>'}</div></div>`
 const perms=(supports('list')?pathField('列表范围（留空禁止访问）','source',g.source,'dir',false):'')+
  (supports('read')?check('允许用户手动选择范围内的单个小文件交给应用','read',g.read):'')+
  (supports('create')?pathField('导出目录（仅可新建 .txt，留空禁止）','output',g.output,'dir',false):'')
 return dialog('使用授权 · '+p.name,root+privateAccess(g.private)+perms+schedule+hint('管理员可以使用本机应用。每次访问仍需通过当前用户的目录权限检查。保存后应用进程会重建，个人数据保留。'),{
  wide:true,ready:form=>{
   bindPaths(form)
   for(const list of $$('.os-options',form))pageRows(list,{size:12,label:'按名称搜索',search:e=>e.textContent})
  },ok:'保存授权',submit:(x,all)=>cmd('grant',{id:p.id,digest:p.digest,revision,grant:{private:x.private,every:Number(x.every)||0,runAs:Number(x.every)?x.runAs||'':'',users:all.getAll('user'),groups:all.getAll('group'),source:x.source||'',read:!!x.read,output:x.output||''}})
 })
}
const intro=`<div class="store-banner">
 <div><span>ZSLM NAS &nbsp; / &nbsp; APPS</span><h2>作死Nas 应用商店</h2><p>让每个应用都有自己的空间</p></div>
 <svg viewBox="0 0 290 140" aria-hidden="true">
 <g fill="#f5ffff"><path d="M7 60q1-16 17-14c2-23 37-24 42 0q19-2 20 14Z"/><path d="M205 34q1-12 14-11c5-19 34-16 35 4q12-1 14 7Z"/></g>
 <path d="M0 139Q64 86 148 116Q239 78 300 114v32H0Z" fill="#83ccbf"/>
 <path d="M0 152q108-74 310-27v30Z" fill="#a9dfbf"/>
 <path d="M68 52h161v82H68z" fill="#ffefd8" stroke="#ae7865" stroke-width="2.7"/>
 <path d="M85 75h82v42H85zM182 75h31v58h-31z" fill="#77bde2" stroke="#bd765f" stroke-width="3"/>
 <path d="M104 76 85 95m31-19L85 107m80-14-20 23m64-38-25 25" stroke="#bbe9ef" stroke-width="4"/>
 <path d="M78 115h94v9H78z" fill="#ce8574"/><path d="M187 102h2" stroke="#fff" stroke-width="4"/>
 <path d="M103 115Q93 99 103 93L104 78l16 11q13-4 22 0l12-12 3 16q8 9-2 22Z" fill="#fffbec" stroke="#694965" stroke-width="2.4" stroke-linejoin="round"/>
 <path d="m106 84 8 6h-8m47-6-7 6h8" fill="#ffbab3"/>
 <path d="M117 100v3m24-3v3m-18 4q4 5 6 0 3 5 6 0" stroke="#694965" stroke-width="3" fill="none" stroke-linecap="round"/>
 <g fill="#ffad9c"><ellipse cx="112" cy="106" rx="5" ry="2.3"/><ellipse cx="147" cy="106" rx="5" ry="2.3"/></g>
 <path d="M53 53 74 21h146l23 32Z" fill="#fff4db" stroke="#ac695e" stroke-width="2.4" stroke-linejoin="round"/>
 <path d="M74 21h20L80 53H53ZM115 21h21l-2 32h-27Zm42 0h20l12 32h-27Zm42 0h21l23 32h-27Z" fill="#ff827d"/>
 ${Array.from({length:7},(_,i)=>`<path d="M${53+i*27} 53v5a13.5 12 0 0 0 27 0v-5Z" fill="${i%2?'#fff3dc':'#fd777a'}" stroke="#b56d68" stroke-width="1.5"/>`).join('')}
 <path d="M92 21v-7h114v7" fill="#bc736b"/>
 <g fill="#fff"><path d="m40 83 3 8 8 3-8 3-3 8-3-8-8-3 8-3Zm211-39 2 6 6 2-6 2-2 6-2-6-6-2 6-2Z"/></g>
 </svg></div>`
export async function market(w){
 let info,entries=[],tab=admin()?'all':'installed',serial=0
 const load=async()=>{
  const n=++serial,data=await api('store')
  const mine=tab==='personal'?(await api('app-data')).entries||[]:[]
  if(n!==serial||w.closed)return
  entries=mine;info=data;await refreshApps(data);draw()
 }
 function card(v){
  const p=v.installed
  const g=info.grants[v.id],run=info.schedules?.[v.id]
  const plan=p&&g?.every?`<div class="stack compact"><small>${esc(g.runAs)} · ${intervals[g.every]} · ${v.enabled?'已开启':'随服务暂停'}</small>
   ${run?`<small>${run.result==='ok'?'已完成':run.result==='error'?'未完成，请核对授权及目录':'运行中'} · ${date(run.last)}</small>`:''}
   ${admin()&&v.enabled?`<div>${action('立即执行','tick','refresh','compact')}</div>`:''}</div>`:''
  const options=v.suspended?tool('trash',p?'卸载并保留数据':'从商店移除',p?'uninstall':'forget'):admin()?`${p?tool('settings','权限设置','grant')+(!v.enabled?tool('disk','迁移个人数据','move-data'):'')+action(v.enabled?'停用':'启用',v.enabled?'stop':'start',v.enabled?'stop':'play','compact')+tool('trash','卸载并保留数据','uninstall'):!v.builtin?tool('trash','从商店移除','forget'):''}
   ${!p||v.update?action(p?'更新':'安装','install','',p?'compact':'primary compact'):''}`:''
  return `<article class="card store-card" data-id="${esc(v.id)}">
   <div class="line">${tile('gn-'+v.id,47)}<div class="grow stack-info"><strong>${esc(v.name)}</strong><small>${esc(v.publisher)} · ${esc(p?.version||v.version)}</small></div>${tool('info','应用详情','details')}</div>
   <p>${esc(v.summary)}</p><div class="toolbar">${labels(v)}</div>${plan}
   <footer>${v.suspended?badge('发行者已隔离','red'):p?(v.enabled?pill('已启用'):badge('已停用','gray')):badge(v.builtin?'随系统提供':'已验证签名','blue')}
   <div class="toolbar">${options}${v.enabled&&info.grants[v.id]?action('打开','launch','','primary compact'):''}</div></footer>
  </article>`
 }
 function publisher([fp,key]){
  const blocked=info.suspended?.includes(fp),apps=info.apps.filter(v=>v.key===key)
  const inUse=apps.filter(v=>v.installed).length
  const button=(name,act,id)=>action(name,act,id,'compact',`data-fp="${esc(fp)}"`)
  return `<div class="card stack">
   <div class="space-between wrap"><strong>${inUse} 个已安装 · ${apps.length} 个目录项</strong>${blocked?badge('已隔离','red'):pill('已信任')}</div>
   ${mono('Ed25519 公钥',key)}${mono('SHA-256',fp)}
   ${apps.length?`<small>${apps.map(v=>esc(v.name)+' ('+esc(v.id)+')').join('、')}</small>`:''}
   <div class="toolbar wrap">${button(blocked?'重试停止实例':'隔离发行者','suspend','shield')}
   ${blocked?button('解除隔离','restore','key'):''}
   ${inUse?'':button('撤销信任','untrust','trash')}</div></div>`
 }
 function myData(){
  return `<div class="card stack">
   <div class="space-between wrap"><h3>我的应用数据</h3>${badge(bytes(entries.reduce((n,x)=>n+x.bytes,0)),'blue')}</div>
   <small>仅显示本账户的应用私有数据。即使应用已被卸载或撤销授权，也可以导出和清除。NAS 文件和导出的报告另行管理。</small>
   ${entries.map(x=>{
     const p=info.apps.find(v=>v.id===x.id)
     return `<div class="space-between wrap line" data-state-id="${esc(x.id)}">
       <div class="stack-info"><strong>${esc(p?.name||x.id)}</strong><small>${esc(x.id)} · ${bytes(x.bytes)} · ${date(x.modified)}</small></div>
       <div class="toolbar">${action('导出','exportData','download','compact')}${action('清除','clearData','trash','compact')}</div>
     </div>`
   }).join('')||empty('暂无个人数据','shield','使用应用保存内容后可以在这里管理。')}
   </div>`
 }
 function retainedData(){
  if(!admin()||!info.retained?.length)return ''
  return `<div class="card stack">
   <h3>已卸载应用的数据目录</h3>
   <small>以下目录仍占用数据盘。可迁回系统盘，不会重新安装应用或更改发行者信任。</small>
   ${info.retained.map(v=>`<div class="line wrap">
    <div class="grow stack-info"><strong>${esc(v.id)}</strong><small>存储池 · ${esc(v.location.volume)}</small></div>
    ${action('迁回系统盘','return-data','disk','compact','data-retained="'+esc(v.id)+'"')}
   </div>`).join('')}
  </div>`
 }
 function draw(){
  const can=admin(),labels=can?{all:'本机商店',installed:'已安装',keys:'发行者',personal:'我的数据'}:{installed:'我的应用',personal:'我的数据'}
  const apps=info.apps.filter(p=>tab==='all'||p.installed)
  const keys=Object.entries(info.keys||{})
  w.html(`<div class="page store-page"><div class="space-between wrap"><div class="tabs">${Object.entries(labels).map(([k,v])=>`<button data-act="tab" data-tab="${k}" class="${k===tab?'active':''}">${v}</button>`).join('')}</div>
    ${can?`<div class="toolbar">${action('存储工具','tools','plugins','compact')}${action('导入应用包','import','plus','primary compact')}</div>`:''}</div>
   ${tab==='all'?intro:''}
   ${tab==='installed'?retainedData():''}
   ${tab==='personal'?myData():tab==='keys'?`${hint('这里只列出本机额外信任的签名公钥。随系统提供的应用和主程序一起构建。')}
    ${keys.map(publisher).join('')||empty('没有额外信任的发行者','shield','导入应用包时请先独立核对公钥指纹。')}`:
    apps.length?`<div class="store-cards">${apps.map(card).join('')}</div>`:empty('暂无可用应用','grid',can?'从本机商店安装并启用应用。':'请联系管理员为此账户授予使用权限。')}
   ${tab==='all'?`<small>${demo()?'本机演示仅运行内置应用。':'离线商店仅使用本机已验证的软件包。'} 新安装或更新的应用默认停用，文件授权为空。</small>`:''}</div>`)
 }
 w.refresh=load
 w.act=async(act,b)=>{
  if(act==='tab'){tab=b.dataset.tab;return load()}
  if(act==='exportData'||act==='clearData'){
   const id=b.closest('[data-state-id]')?.dataset.stateId
   const entry=entries.find(x=>x.id===id)
   if(!entry)return
   const clear=act==='clearData'
   const ok=await dialog((clear?'清除个人数据':'导出个人数据')+' · '+id,
     mono('本账户记录',bytes(entry.bytes)+' · '+date(entry.modified))+
     (clear?hint('这将关闭本账户的应用实例并删除当前记录，不能从回收站恢复。仍启用的定时服务以后可以再次写入。','warning')+guard('ERASE '+id):
       hint('导出应用保存的原始二进制数据。内容可能涉及隐私，请妥善保管，不要直接运行。')),
     {danger:clear,ok:clear?'清除':'导出',submit:x=>api('app-data',{id,revision:entry.revision,action:act,confirm:x.confirm})})
   if(ok){
    if(clear){
     state.windows.get('gn-'+id)?.close()
     notice('已清除本账户的 '+id+' 数据')
    }else{
     const raw=Uint8Array.from(atob(ok.data),c=>c.charCodeAt(0))
     localDownload(id+'-'+ok.sha256.slice(0,12)+'.bin',raw,'application/octet-stream')
    }
    await load()
   }
   return
  }
  if(act==='return-data'){
   const v=info.retained?.find(x=>x.id===b.dataset.retained)
   if(!v)return
   const done=await dialog('迁回系统盘 · '+v.id,
     mono('原数据目录',appLocation(v))+mono('系统盘',rootDir+'/data/'+v.id+'/default')+
     hint('请先确认原存储池健康、已挂载且已有备份。迁移将校验每个用户的数据，成功后清理原副本。','warning'),{
       wide:true,ok:'迁回系统盘',submit:()=>cmd('return-data',{id:v.id,revision:info.revision,location:{generation:v.location.generation}})
     })
   if(done){notice('数据已迁回系统盘');await load()}
   return
  }
  if(act==='tools')return openApp('plugins')
  if(act==='import'){try{await packImport(info)}finally{tab='all';await load()}return}
  if(act==='suspend'||act==='restore'){
   const fp=b.dataset.fp,key=info.keys[fp],stop=act==='suspend'
   const targets=info.apps.filter(v=>v.key===key&&v.installed)
   const list=targets.map(v=>esc(v.name)+' ('+esc(v.id)+')').join('、')
   const verb=stop?'隔离发行者':'解除隔离'
   const notes=stop?'等待已开始的请求结束，停用全部相关应用与后台计划，并禁止导入、更新和启动。保留个人数据和授权配置。已发送的内容无法撤回。':'仅在独立确认签名密钥和应用安全后操作。解除后可以再次导入和安装，已有应用仍需逐个核对权限和启用。'
   const ok=await dialog(verb,hint(notes,'warning')+(list?`<p>涉及 ${list}</p>`:'')+mono('SHA-256',fp)+guard(act.toUpperCase()+' '+fp),{
    danger:true,ok:verb,submit:x=>cmd(act,{key,confirm:x.confirm})
   })
   if(ok&&stop)for(const v of targets)state.windows.get('gn-'+v.id)?.close()
   await load()
   return
  }
  if(act==='untrust'){
   const fp=b.dataset.fp
   const ok=await dialog('撤销发行者信任',hint('需要先卸载该发行者的应用。未安装的应用包会从本机商店移除。','warning')+mono('SHA-256',fp)+guard('UNTRUST '+fp),{danger:true,ok:'撤销',submit:x=>cmd('untrust',{confirm:x.confirm,key:info.keys[fp]})})
   if(ok)await load()
   return
  }
  const id=b.closest('[data-id]')?.dataset.id,v=info.apps.find(x=>x.id===id)
  if(!v)return
  if(act==='launch')return openApp('gn-'+id)
  if(act==='move-data'){if(await moveData(v,info.revision)){notice('个人数据目录已更新');await load()}return}
  if(act==='details')return view('应用详情',details(v)+(admin()?storageInfo(v):'')+mono('本机标识',v.digest)+(v.key?mono('签名公钥',v.key):'')+hint('单用户隔离运行，无外部网络，不直接挂载 NAS 磁盘。每个账户拥有独立的 128 KiB 应用数据空间。'))
  if(act==='tick'){
   const ok=await dialog('运行定时服务',hint('将以 '+info.grants[id].runAs+' 的权限在后台执行一次，重新计算下次执行时间。'),{ok:'立即执行',submit:x=>cmd('tick',{id,digest:v.installed.digest})})
   if(ok){notice('定时服务已完成');await load()}
   return
  }
  if(act==='grant'){
   if(await authorize(v.installed,info.grants[id]||{},info.revision)){state.windows.get('gn-'+id)?.close();notice('使用权限已更新');await load()}
   return
  }
  const verb={start:'启用',stop:'停用',install:v.installed?'更新':'安装',uninstall:'卸载',forget:'从商店移除'}[act]
  if(!verb)return
  const risk=['uninstall','forget'].includes(act),phrase={uninstall:'REMOVE ',forget:'FORGET '}[act]
  const desc={
   start:'将验证可执行文件并进行启动检查。应用按账户隔离运行，在首次打开时启动，空闲后可自动休眠。',
   stop:'结束所有用户的应用进程。个人数据不会删除。',
   install:'安装后默认停用。可在权限设置中配置读写范围。应用始终可保存自己的隔离配置。更新会重置目录授权。',
   uninstall:'结束进程并清除应用的授权。个人数据与离线安装包保留。'+(v.location?.volume?'卸载后仍可在「已安装」中把数据迁回系统盘。':''),
   forget:'移除商店里的离线包。个人数据、历史版本与发行者绑定保留。'
  }[act]
  const ok=await dialog(verb+' · '+v.name,(act==='install'?details(v)+storageInfo(v)+privateAccess(v.builtin&&['gn-notes','gn-tasks','gn-watch'].includes(v.id)?'write':'none'):'')+hint(desc,risk?'warning':'info')+(phrase?guard(phrase+id):''),{
   ok:verb,wide:act==='install',danger:risk,submit:x=>cmd(act,{id,grant:act==='install'?{private:x.private}:undefined,digest:['install','forget'].includes(act)?v.digest:v.installed.digest,confirm:x.confirm})
  })
  if(ok){notice('已'+verb+' '+v.name);await load()}
 }
 await load()
}
