import {$,$$,prompts,esc,check,select,field,action,hint,formNav,formTabs,pill,join,state,notice,hostInfo,appLocations} from './core.js'
import {mountList,pageRows} from './pages.js'
import {grantBrowser} from './files.js'

export const permissionTitle={list:'列出目录',read:'读取选中的文件',create:'新建文件',modify:'修改选中的文件',trash:'移至回收站',http:'HTTP',https:'HTTPS',tcp:'TCP',notify:'完成通知',background:'定时运行'}
const directoryBits={list:1,read:2,create:4,modify:8,trash:16}
export const rightsText=mask=>Object.entries(directoryBits).filter(([,n])=>mask&n).map(([name])=>permissionTitle[name]).join('、')||'不可用'
export const networkTitle={off:'禁止联网',public:'允许公网',list:'指定目标'}
export const grantDetails=(g,actual)=>`<div class="stack compact">${g.enabled?pill('授权中'):pill('未授权','gray')}
 ${(g.directories||[]).map((v,i)=>`<div class="stack compact"><strong class="selectable">${esc(v.path)}</strong><small>${rightsText(v.access)}${actual?.[i]?' · 目录当前可用权限为'+rightsText(actual[i].access):''}</small></div>`).join('')||'<small>无目录授权</small>'}
 <small>${networkTitle[g.network.mode]} · ${({inherit:'继承全局代理',direct:'直连',custom:'专用代理'})[g.network.route?.mode]||'按组件策略'}</small>
 ${(g.network.rules||[]).map(r=>`<small>${esc(r.protocol.toUpperCase()+' · '+r.target+' · '+r.port)}</small>`).join('')}
 ${g.every?`<small>每 ${g.every} 分钟运行</small>`:''}${g.notify?'<small>允许发送完成通知</small>':''}</div>`

// Capabilities come from the signed manifest or the built-in adapter.
// Credentials belong to the broker. The program never receives them.
export async function editGrant(w,{pkg,user,homes=[],previous,save,initial,adapter}){
 const {dialog}=prompts(w),m=pkg.manifest
 const has=k=>m.permissions.some(p=>p.name===k)
 const choices=Object.keys(directoryBits).filter(name=>has(name)&&name!=='list')
 const dirs=has('list')||choices.length>0
 const protocols=Object.fromEntries(['https','http','tcp'].filter(has).map(n=>[n,n.toUpperCase()]))
 const net=Object.keys(protocols).length>0
 const old=previous?.enabled&&previous.digest===pkg.digest?previous:null
 const n=old?.network||{mode:'off',route:{mode:'inherit'}}
 const directory=(d={})=>`<div class="card stack compact" data-directory>
  <div class="path-field">${field('池内目录','path',d.path||'','text','required maxlength="2048" placeholder="/存储池/user/账户/目录"')}${action('选择','select-directory','folder')}</div>
  <div class="space-between wrap"><div class="line wrap">${has('list')?pill('列出目录','blue'):pill('仅定位目录','gray')}
  ${choices.map(name=>check(permissionTitle[name],name,!!(d.access&directoryBits[name]))).join('')}</div>
  ${action('移除','discard','minus','compact')}</div></div>`
 const rule=(r={})=>`<div class="card stack compact" data-destination><div class="form-grid">${select('协议','protocol',protocols,r.protocol)}${field('端口','port',r.port||'','number','min=1 max=65535 required')}</div>
 ${field('地址或网段','target',r.target||'','text','required maxlength="253" placeholder="api.example.org 或 IP / CIDR"')}
 ${action('移除','discard','minus','compact')}</div>`
 const tabs={about:'使用范围',...dirs&&{dirs:'目录权限'},...net&&{network:'网络与代理'}}
 const intro=`<div data-fields="about" class="stack"><strong>${esc(m.name)} · ${esc(user)}</strong>${hint(adapter?.about||'每个用户拥有独立配置。勾选的目录仍受用户自身权限约束，子目录的拒绝规则始终生效。')}
 ${previous&&previous.digest!==pkg.digest?hint('版本已变更，请重新选择权限。','warning'):''}
 ${m.permissions.map(v=>`<div class="stack compact"><strong>${esc(permissionTitle[v.name])}</strong><small>${esc(v.reason)}</small></div>`).join('')}
 ${has('notify')?check('允许完成通知','notify',old?.notify):''}
 ${has('background')?select('后台运行间隔','every',{0:'关闭',15:'15 分钟',60:'1 小时',360:'6 小时',1440:'24 小时'},String(old?.every||0))+hint('定时运行使用第一个目录，不会选中文件。'):''}</div>`
 const folders=dirs?`<div data-fields="dirs" class="stack">${hint(adapter?.directory||'可添加多个互不包含的目录。仅选读取即为只读。需要写入时逐项授权。普通应用不会获得主机路径。')}
 <div class="line wrap grant-homes"></div>
 <div data-directories class="stack">${(old?.directories||[]).map(directory).join('')}</div><div class="toolbar wrap">${action('添加目录','add-directory','plus','compact')}
 ${user===state.me.user?action('新建应用数据目录','new-app-data','folder','compact'):''}</div></div>`:''
 const modes={off:networkTitle.off,list:networkTitle.list,...(has('https')||has('http'))&&{public:networkTitle.public}}
 const network=net?`<div data-fields="network" class="stack">
  ${select('网络权限','mode',modes,n.mode)}<div class="stack" data-connection>
  ${hint(adapter?.network||'公网限已声明的 HTTP 80 与 HTTPS 443。其他端口和局域网 IP 需单独授权。域名须完整匹配，只解析公网地址。TCP 只接受 IP 或网段。')}
  <div data-rules class="stack">${(n.rules||[]).map(rule).join('')}</div>${action('添加目标','add-rule','plus','compact')}
  ${select('代理','route',{inherit:'继承全局',direct:'直连',custom:'专用代理'},n.route?.mode)}
  <div class="stack" data-dedicated>${field('代理地址','proxy',n.route?.proxy,'text','required placeholder="https://proxy.example.org:443" maxlength="320"')}
  <div class="form-grid">${field('用户名','proxyUser',n.route?.user,'text','maxlength="255"')}${field('密码','proxyPassword','','password','maxlength="255"')}</div>
  ${hint('带密码时使用 HTTPS 或固定 IP。同一版本、地址和用户名下，密码留空沿用已保存值。代理不可用时不会自动直连。')}</div></div></div>`:''
 return dialog('应用授权 · '+m.name,formNav(tabs)+intro+folders+network,{ok:'保存授权',wide:true,ready:form=>{
  formTabs(form,Object.hasOwn(tabs,initial)?initial:'about')
  const toggle=(selector,on)=>{
   const part=$(selector,form)
   part.hidden=!on
   for(const el of $$('input,select,button',part))if(!el.closest('.window-list-bar'))el.disabled=!on
  }
  if(net){
   const update=()=>{
    const active=form.elements.mode.value!=='off'
    toggle('[data-connection]',active)
    toggle('[data-dedicated]',active&&form.elements.route.value==='custom')
   }
   form.elements.mode.onchange=update
   form.elements.route.onchange=update
   update()
  }
  const directories=$('[data-directories]',form),destinations=$('[data-rules]',form)
  const refreshDirs=pageRows(directories,{label:'搜索已授权目录',size:4,search:row=>$('[name=path]',row).value})
  const refreshRules=pageRows(destinations,{label:'搜索地址、端口或协议',size:4,search:row=>['protocol','target','port'].map(name=>$('[name='+name+']',row).value).join(' ')})
  if(dirs&&homes.length)mountList($('.grant-homes',form),{items:homes,size:6,label:'搜索个人目录',search:p=>p,render:(path,i)=>action(path,'home','folder','compact',`data-n="${i}"`)})
  form.addEventListener('click',async e=>{
   const btn=e.target.closest('[data-act]'),op=btn?.dataset.act
   if(op==='discard'){
    const row=btn.closest('[data-directory],[data-destination]'),refresh=directories?.contains(row)?refreshDirs:refreshRules
    row.remove();refresh();return
   }
   if(op==='select-directory'){
    const input=$('[name=path]',btn.closest('[data-directory]'))
    const p=await grantBrowser(w).picker('dir',input.value||homes[0]||'/',{title:'选择目录 · 保存时核对 '+user+' 的实际权限'})
    if(p)input.value=p
   }
   if(['home','add-directory','new-app-data'].includes(op)){
    if($$('[data-directory]',form).length>=32)return notice('每个应用最多授权 32 个目录',true)
    let path=op==='home'?homes[btn.dataset.n]:''
    if(op==='new-app-data'){
     try{
      const browser=grantBrowser(w)
      const pools=(await browser.entries('/')).items.filter(v=>v.dir)
      if(!pools.length)return notice('请先创建或挂载存储池',true)
      const locations=appLocations((await hostInfo('inventory')).appStorage,pools.map(v=>v.name),adapter?'addon:autotask':'app:'+m.id)
      const choices=Object.fromEntries(Object.entries(locations).map(([k,l])=>k?['/'+k,l+' / system']:['',l]))
      path=await dialog('新建应用数据目录',select('存储池','pool',choices,Object.keys(choices)[0],'required')+
       field('目录名','folderName',m.id,'text','required maxlength="200"')+
       hint('在存储池的 system 下新建空目录。保存授权后才能使用，取消授权或卸载应用仍保留目录。已有目录请用“选择”。'),
       {ok:'新建目录',submit:async x=>{
        const dest=join(x.pool+'/system',x.folderName)
        await browser.run('mkdir',dest)
        return dest
       }})
      if(!path||!form.isConnected)return
     }catch(err){return notice(err.message,true)}
    }
    directories.insertAdjacentHTML('beforeend',directory({path}))
    refreshDirs(directories.lastElementChild)
    $$('[data-directory] input',form).filter(v=>v.name==='path').at(-1).focus()
   }
   if(op==='add-rule'){
    if(destinations.children.length>=64)return notice('每个应用最多设置 64 个网络目标',true)
    destinations.insertAdjacentHTML('beforeend',rule())
    refreshRules(destinations.lastElementChild)
    $('[name=target]',destinations.lastElementChild).focus()
   }
  })
 },submit:(x,_,form)=>{
  const directories=$$('[data-directory]',form).map(el=>{
   const access=choices.reduce((bits,k)=>bits|($('[name='+k+']',el).checked?directoryBits[k]:0),1)
   if(!has('list')&&access===1)throw Error('请选择要允许的文件操作')
   if((access&24)&&!(access&2))throw Error('修改或移至回收站需要先允许读取所选文件')
   return {path:$('[name=path]',el).value,access}
  })
  const mode=x.mode||'off'
  const rules=mode==='off'?[]:$$('[data-destination]',form).map(el=>({protocol:$('[name=protocol]',el).value,port:+$('[name=port]',el).value,target:$('[name=target]',el).value.trim().toLowerCase()}))
  if(mode==='list'&&!rules.length)throw Error('请在网络与代理中添加允许的目标')
  const route={mode:x.route||'inherit'}
  if(route.mode==='custom')Object.assign(route,{proxy:x.proxy.trim(),user:x.proxyUser,password:x.proxyPassword})
  return save({id:previous?.id||'',app:m.id,digest:pkg.digest,user,enabled:true,directories,network:{mode,rules,route},notify:!!x.notify,every:+x.every||0})
 }})
}
