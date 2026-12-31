import {prompts,formTabs,formNav,api,state,demo,action,esc,icon,field,select,check,hint,openApp,pill} from './core.js'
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
const networkTabs={proxy:'系统代理',dns:'DNS 解析',hosts:'域名映射'}
export function networkPage(d,tab='proxy'){
 const cfg=d.settings,p=cfg.network||{},trial=d.trialId
 const actionButtons=trial?action('保留设置','network-keep','check','primary')+action('立即还原','network-restore','undo'):action('编辑设置','editProxy','edit','primary')
 const sections={
  proxy:()=>row('系统代理',cfg.proxy||'直连')+
    (cfg.proxy?row('代理认证',d.hasPassword?'已配置 · 凭据单独保存':'未配置')+row('网络策略',p.required?'必须经过代理':'按服务设置'):'')+
    row('GitHub 版本与附加组件',p.githubProxyDNS?'代理端解析':'跟随系统')+
    row('云连接',p.cloudDirect?'直连':p.cloudProxyDNS?'代理端解析':'跟随系统')+
    row('系统更新',p.aptDirect?'直连':'跟随系统')+
    (p.bypass?.length?row('直连例外',p.bypass.join(' · ')):'')+
    hint('系统代理适用于 APT 和读取代理设置的新进程。虚拟机、应用沙箱和采用独立网络栈的软件需要单独配置。'),
  dns:()=>`<div>${pill(methods[p.dns||'system'],'blue')}</div>`+
    (p.resolvers?.map((s,i)=>row(i?'备用 '+i:'首选',s)).join('')||'<p>沿用网卡和操作系统提供的 DNS。</p>')+
    (p.dns==='doh'?row('DoH 出站',p.dohProxy?'使用系统代理':'直连'):'')+
    hint('在网卡中可设置链路 DNS。这里管理系统服务、代理与中继的解析策略。'),
  hosts:()=>Object.entries(p.hosts||{}).map(([k,v])=>row(k,v.join(' · '))).join('')||hint('还没有固定映射。可为代理、时间服务器或 DoH 服务指定地址。')
 }
 return `${trial?hint('试用中，'+new Date(d.trialUntil*1000).toLocaleTimeString('zh-CN',{hour12:false})+' 前未确认将自动还原。试用期间不能开始系统更新。','warning'):''}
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
   if(result)await view('连接诊断结果',row('目标','deb.debian.org')+row('解析方式',result.source==='hosts'?'固定映射':methods[result.source])+row('返回地址',result.resolved+' 个')+row('连接路径',result.proxy?'系统代理':'直连')+row('连接建立',result.connected?'成功':'未连接')+row('TLS 认证',result.tls?'成功':'未通过')+(result.failure?hint(result.failure,'warning'):''))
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
   <div class="stack" data-fields="proxy">
   ${field('地址，留空直连','proxy',cfg.proxy,'url','placeholder="https://proxy.example.net:8443"')}
   <small>支持 HTTP、HTTPS 和 SOCKS5。请勿将凭据放在地址中。HTTP 与 SOCKS5 认证只适用于可信网络。</small>
   ${demo()?'':`<div class="net-group">${field('代理用户名','proxyUser',p.user||'','text','maxlength="255"')}${field('代理密码','proxyPassword','','password',d.hasPassword?'placeholder="同一代理和解析路径可留空保留"':'maxlength="255"')}</div>`}
   <div class="os-options">
   ${check('必须经过代理','required',p.required)}
   ${check('云连接直连','cloudDirect',p.cloudDirect)}
   ${check('由代理解析中继域名','cloudProxyDNS',p.cloudProxyDNS)}
   ${check('由代理解析 GitHub 发行域名','githubProxyDNS',p.githubProxyDNS)}
   ${check('系统更新直连','aptDirect',p.aptDirect)}
   </div>
   ${field('直连例外，使用空格分隔','bypass',(p.bypass||[]).join(' '),'text','placeholder="nas.example.net 192.168.1.0/24"')}
   </div><div class="stack" data-fields="dns">
   ${select('解析方式','dns',methods,p.dns||'system')}
   ${area('首选与备用地址，最多四行','resolvers',(p.resolvers||[]).join('\n'),'https://dns.example.net/dns-query')}
   ${check('DoH 使用系统代理','dohProxy',p.dohProxy)}
   </div><div class="stack" data-fields="hosts">
   ${area('固定映射，每行填写域名和一个或多个 IP','hosts',formatHosts(p.hosts),'dns.example.net 192.0.2.10 2001:db8::10\nproxy.example.net 192.0.2.11')}
   ${hint('使用 DoH 时需给解析器域名提供引导 IP。若 DoH 走代理，代理域名也需映射。强制代理时如需避免明文 DNS，请同时配置经代理的 DoH。')}
   </div>
   ${hint('更改后将重连中继。120 秒内未确认将自动还原，请保留本机管理入口。','warning')}
 </div>`
 const result=await dialog('网络设置',body,{wide:true,ok:'试用 120 秒',ready:form=>{
   formTabs(form,tab)
   const f=form.elements
   const sync=()=>{
    f.resolvers.disabled=f.dns.value==='system'
    f.resolvers.required=!f.resolvers.disabled
    f.resolvers.placeholder=f.dns.value==='manual'?'192.0.2.10\ntcp://[2001:db8::20]:5353':'https://dns.example.net/dns-query'
    f.dohProxy.disabled=f.dns.value!=='doh'
    f.githubProxyDNS.disabled=f.dns.value!=='system'
    f.cloudProxyDNS.disabled=f.dns.value!=='system'||f.cloudDirect.checked
    f.aptDirect.disabled=f.required.checked
    f.cloudDirect.disabled=f.required.checked
   }
   form.addEventListener('change',sync);sync()
 },submit:x=>{
   const network={
     dns:x.dns==='system'?'':x.dns,resolvers:list(x.resolvers||''),hosts:hosts(x.hosts),
     user:x.proxyUser||'',password:x.proxyPassword||'',required:!!x.required,dohProxy:!!x.dohProxy,
     cloudDirect:!!x.cloudDirect,cloudProxyDNS:!!x.cloudProxyDNS,githubProxyDNS:!!x.githubProxyDNS,aptDirect:!!x.aptDirect,bypass:list(x.bypass)
   }
   const next={...cfg,network,proxy:x.proxy.trim()}
   return api('system',{action:'network',settings:next})
 }})
 if(result)apply(result)
}
