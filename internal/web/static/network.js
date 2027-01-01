import {$,$$,prompts,formTabs,formNav,api,state,demo,action,esc,icon,field,select,check,hint,openApp,pill} from './core.js'
const {dialog,view}=prompts('system')

const row=(k,v)=>`<div class="net-row"><span>${esc(k)}</span><strong class="selectable">${esc(v||'—')}</strong></div>`
const methods={system:'跟随系统',manual:'手动 DNS',doh:'DNS over HTTPS'}
const list=t=>t.split(/[\s,，]+/).map(x=>x.trim()).filter(Boolean)
const area=(label,name,value,placeholder)=>`<label class="field"><span>${esc(label)}</span><textarea name="${name}" spellcheck="false" rows="3" placeholder="${esc(placeholder)}">${esc(value)}</textarea></label>`
const formatHosts=h=>Object.entries(h||{}).map(([name,ips])=>name+' '+ips.join(' ')).join('\n')
function hosts(text){
 const result=Object.create(null)
 for(const part of text.split('\n')){
  if(!part.trim())continue
  const [key,...ips]=list(part)
  const host=key?.toLowerCase()
  if(!host||host in result||ips.length===0)throw Error('每行一个域名，后面用空格分隔 IP，不可重复')
  result[host]=ips
 }
 return result
}
const networkTabs={proxy:'系统代理',routes:'服务分流',dns:'DNS 解析',hosts:'域名映射'}
const services={apt:'Debian 更新与软件包',docker:'Docker 镜像下载',release:'作死Nas 版本检查',catalog:'应用商店与应用包',addons:'附加组件安装',relay:'云服务连接',smtp:'SMTP 邮件',push:'消息推送',doh:'DNS over HTTPS'}
const modes={inherit:'跟随全局',direct:'直连',custom:'专用代理'}
const getRoute=(p,id)=>p.routes?.[id]||{mode:id==='apt'&&p.aptDirect||id==='relay'&&p.cloudDirect?'direct':'inherit'}
export function routeLabel(cfg,id){
 const p=cfg.network||{},r=getRoute(p,id)
 if(r.mode==='direct')return '直连'
 return modes[r.mode]+' · '+(r.mode==='custom'?r.proxy:cfg.proxy||'直连')
}
// A local plan, never a probe. No personal SMTP or push credentials.
export function outboundPlan(cfg){
 const p=cfg.network||{}
 const endpoints={
  apt:'deb.debian.org、security.debian.org · TCP 443',
  release:'api.github.com · TCP 443',docker:'已选仓库、认证与内容分发域名 · TCP 443 或指定端口',
  catalog:'签名目录与应用包的 HTTPS 站点',addons:'GitHub 与发行文件站点 · TCP 443',
  relay:'已配置的云服务地址与端口',smtp:'各账户的邮件服务器 · TCP 465、587 或指定端口',
  push:'各账户配置的推送站点 · HTTPS',
  doh:(p.resolvers||[]).map(v=>{try{return new URL(v).host}catch{return ''}}).filter(Boolean).join('、')
 }
 const hops=Object.entries(services).filter(([id])=>id!=='doh'||p.dns==='doh').map(([id,name])=>{
  const r=getRoute(p,id)
  const exceptions=id==='apt'&&r.mode==='inherit'?['deb.debian.org','security.debian.org'].filter(n=>p.bypass?.includes(n)):[]
  const via=routeLabel(cfg,id)+(exceptions.length?' · '+exceptions.join('、')+' 直连':'')
  return `<div class="stack compact">${row(name,via)}<small class="selectable">目标 · ${esc(endpoints[id])}</small></div>`
 })
 const dns=p.dns==='manual'?(p.resolvers||[]).join('、'):p.dns==='doh'?'使用下列 DoH 线路':'网卡或系统 DNS · UDP / TCP 53'
 return row('域名解析',dns)+row('网络校时','NTP · UDP 123')+hops.join('')+
  (p.bypass?.length?row('全局直连例外',p.bypass.join('、')):'')+
  hint('规则按实际连接 IP 匹配。使用代理时需允许到代理的连接，并留意解析器、直连例外、重定向与各组件的专用线路。此清单不发起探测或自动放行。')
}

function routeEditor(d,p,initial){
 return `<div class="stack" data-fields="routes">${select('内置服务','routeService',services,initial)}
  ${Object.entries(services).map(([id,name])=>{
   const r=getRoute(p,id)
   return `<div class="stack" data-route="${id}" hidden>
    ${select(name+'的出站方式',id+'Mode',modes,r.mode)}
    <div class="stack" data-custom hidden>
     ${field('专用代理地址',id+'Address',r.proxy||'','text','maxlength="310" placeholder="https://proxy.example.net:8443"')}
     ${demo()?'':`<div class="grid2">${field('代理账号',id+'User',r.user||'','text','maxlength="255"')}${field('代理密码',id+'Password','','password',d.routePasswords?.[id]?'placeholder="不更改凭据时可留空"':'maxlength="255"')}</div>`}
    </div></div>`
  }).join('')}
  ${hint('未设全局代理时仍可使用专用代理。强制代理与直连冲突。专用代理不继承全局的登录凭据和直连例外。仅在可信网络使用 HTTP 或 SOCKS5 认证。')}
  ${hint('组件安装和运行时分开管理。运行时目录与网络权限请到组件详情配置。')}</div>`
}
function routeValues(x){
 const routes={}
 for(const [id,name] of Object.entries(services)){
  const mode=x[id+'Mode']
  if(mode==='direct'){
   if(x.required)throw Error(name+'配置为直连，请先取消强制代理或修改此服务的策略')
   routes[id]={mode}
  }else if(mode==='custom'){
   const proxy=x[id+'Address'].trim()
   if(!proxy)throw Error('请填写'+name+'的专用代理地址')
   routes[id]={mode,proxy,user:x[id+'User']||'',password:x[id+'Password']||''}
  }
 }
 return routes
}
export function networkPage(d,tab='proxy'){
 const cfg=d.settings,p=cfg.network||{},trial=d.trialId
 const actionButtons=trial?action('保留设置','network-keep','check','primary')+action('立即还原','network-restore','undo'):action('编辑设置','editProxy','edit','primary')
 const sections={
  proxy:()=>row('系统代理',cfg.proxy||'直连')+
    (cfg.proxy?row('代理认证',d.hasPassword?'已配置 · 凭据单独保存':'未配置')+row('网络策略',p.required?'必须经过代理':'按服务设置'):'')+
    row('GitHub 版本与附加组件',p.githubProxyDNS?'代理端解析':'跟随系统')+
    row('云连接',routeLabel(cfg,'relay'))+
    row('系统更新',routeLabel(cfg,'apt'))+
    (p.bypass?.length?row('直连例外',p.bypass.join(' · ')):'')+
    hint('系统代理适用于 APT 和读取代理设置的新进程。虚拟机、应用沙箱和采用独立网络栈的软件需要单独配置。'),
  routes:()=>Object.entries(services).map(([id,name])=>`<div class="route-row"><span class="stack-info"><b>${esc(name)}</b><small class="selectable">${esc(routeLabel(cfg,id))}${d.routePasswords?.[id]?' · 已认证':''}</small></span>
   ${trial?'':action('配置','network-route-'+id,'edit','compact')}</div>`).join('')+
   hint('此处管理内置服务的对外请求。局域网共享、DHCP、NTP 和虚拟机网络不通过 HTTP 代理。'),
  dns:()=>`<div>${pill(methods[p.dns||'system'],'blue')}</div>`+
    (p.resolvers?.map((s,i)=>row(i?'备用 '+i:'首选',s)).join('')||'<p>沿用网卡和操作系统提供的 DNS。</p>')+
    (p.dns==='doh'?row('DoH 出站',routeLabel(cfg,'doh')):'')+
    hint('在网卡中可设置链路 DNS。这里管理系统服务、代理与中继的解析策略。'),
  hosts:()=>Object.entries(p.hosts||{}).map(([k,v])=>row(k,v.join(' · '))).join('')||hint('还没有固定映射。可为代理、时间服务器或 DoH 服务指定地址。')
 }
 return `${trial?hint('试用中，'+new Date(d.trialUntil*1000).toLocaleTimeString('zh-CN',{hour12:false})+' 前未确认将自动还原。试用期间不能开始系统更新、拉取镜像或连接应用网络。','warning'):''}
 <div class="card stack">
 <div class="space-between wrap"><div class="line"><span class="mini-icon">${icon('network',23)}</span><h2>${networkTabs[tab]}</h2></div>
 <div class="toolbar wrap">${actionButtons}</div></div>
 ${sections[tab]()}
 <div class="line wrap">${action('连接诊断','network-test','activity','compact',demo()?'disabled':'')}${state.me.remote?'':action('远程访问','remote','cloud','compact')}</div>
 </div>`
}
export async function networkAction(op,d,apply,tab){
 if(op==='remote')return openApp('system',{tab:'remote'})
 const cfg=d.settings,p=cfg.network||{}
 if(op==='network-test'){
   const result=await dialog('连接诊断',hint('使用当前网络策略解析 deb.debian.org，并验证 HTTPS 握手。不会下载或安装软件。'),{ok:'开始检查',submit:x=>api('system',{action:op})})
   if(result)await view('连接诊断结果',row('目标','deb.debian.org')+row('解析方式',result.source==='hosts'?'固定映射':methods[result.source])+row('返回地址',result.resolved+' 个')+row('连接路径',result.proxy?routeLabel(cfg,'apt'):'直连')+row('连接建立',result.connected?'成功':'未连接')+row('TLS 认证',result.tls?'成功':'未通过')+(result.failure?hint(result.failure,'warning'):''))
   return
 }
 if(op==='network-keep'||op==='network-restore'){
   const keep=op==='network-keep'
   const result=await dialog(keep?'保留网络设置':'还原网络设置',hint(keep?'请确认常用服务和管理入口均可连接。':'将还原上一次确认的代理、DNS 和域名映射，远程连接可能中断。'),{ok:keep?'保留':'还原',submit:x=>api('system',{action:op,trialId:d.trialId})})
   if(result)apply(result)
   return
 }
 const body=`<div class="net-form stack">
   ${formNav(networkTabs)}
   ${routeEditor(d,p,op.startsWith('network-route-')?op.slice(14):'apt')}
   <div class="stack" data-fields="proxy">
   ${field('地址，留空直连','proxy',cfg.proxy,'url','placeholder="https://proxy.example.net:8443"')}
   <small>支持 HTTP、HTTPS 和 SOCKS5。请勿将凭据放在地址中。HTTP 与 SOCKS5 认证只适用于可信网络。</small>
   ${demo()?'':`<div class="net-group">${field('代理用户名','proxyUser',p.user||'','text','maxlength="255"')}${field('代理密码','proxyPassword','','password',d.hasPassword?'placeholder="同一代理和解析路径可留空保留"':'maxlength="255"')}</div>`}
   <div class="os-options">
   ${check('必须经过代理','required',p.required)}

   ${check('由代理解析中继域名','cloudProxyDNS',p.cloudProxyDNS)}
   ${check('由代理解析 GitHub 发行域名','githubProxyDNS',p.githubProxyDNS)}

   </div>
   ${field('直连例外，使用空格分隔','bypass',(p.bypass||[]).join(' '),'text','placeholder="nas.example.net 192.168.1.0/24"')}
   </div><div class="stack" data-fields="dns">
   ${select('解析方式','dns',methods,p.dns||'system')}
   ${area('首选与备用地址，最多四行','resolvers',(p.resolvers||[]).join('\n'),'https://dns.example.net/dns-query')}
   ${hint('DoH 的代理方式可在服务分流中单独配置。')}
   </div><div class="stack" data-fields="hosts">
   ${area('固定映射，每行填写域名和一个或多个 IP','hosts',formatHosts(p.hosts),'dns.example.net 192.0.2.10 2001:db8::10\nproxy.example.net 192.0.2.11')}
   ${hint('使用 DoH 时需给解析器域名提供引导 IP。若 DoH 走代理，代理域名也需映射。强制代理时如需避免明文 DNS，请同时配置经代理的 DoH。')}
   </div>
   ${hint('更改后将重连中继，断开应用和附加组件的外连。120 秒内未确认将自动还原，请保留本机管理入口。','warning')}
 </div>`
 const result=await dialog('网络设置',body,{wide:true,ok:'试用 120 秒',ready:form=>{
   formTabs(form,op.startsWith('network-route-')?'routes':tab)
   const f=form.elements
   const sync=()=>{
    f.resolvers.disabled=f.dns.value==='system'
    f.resolvers.required=!f.resolvers.disabled
    f.resolvers.placeholder=f.dns.value==='manual'?'192.0.2.10\ntcp://[2001:db8::20]:5353':'https://dns.example.net/dns-query'
    for(const box of $$('[data-route]',form)){
     const id=box.dataset.route,custom=f.namedItem(id+'Mode').value==='custom'
     box.hidden=f.routeService.value!==id
     $('[data-custom]',box).hidden=!custom
     for(const input of $$('input',box))input.disabled=!custom
    }
    f.githubProxyDNS.disabled=f.dns.value!=='system'
    f.cloudProxyDNS.disabled=f.dns.value!=='system'||f.relayMode.value==='direct'
   }
   form.addEventListener('change',sync);sync()
 },submit:x=>{
   const network={
     dns:x.dns==='system'?'':x.dns,resolvers:list(x.resolvers||''),hosts:hosts(x.hosts),
     user:x.proxyUser||'',password:x.proxyPassword||'',required:!!x.required,routes:routeValues(x),
     cloudProxyDNS:!!x.cloudProxyDNS,githubProxyDNS:!!x.githubProxyDNS,bypass:list(x.bypass)
   }
   const next={...cfg,network,proxy:x.proxy.trim()}
   return api('system',{action:'network',settings:next})
 }})
 if(result)apply(result)
}
