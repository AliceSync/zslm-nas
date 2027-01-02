import {$,state,hostInfo,hostAction,esc,field,select,check,action,tool,icon,loading,hint,badge,pill,date,notice} from './core.js'

import {installFeature} from './feature-packages.js'
import {firewall,firewallAction} from './firewall.js'
const line=(label,value)=>`<div class="net-row"><span>${esc(label)}</span><strong class="selectable">${esc(value||'—')}</strong></div>`
const methods={dhcp:'自动获取 IPv4',static:'静态 IPv4'}
function interfaces(d){
 const t=d.trial
 const trial=t?`<div class="card stack link-trial"><div class="line wrap">${pill('试用中','orange')}<strong>${esc(t.name)} · ${esc(t.config.address||'DHCP')}</strong></div>
  ${hint('请用生效后的管理地址登录确认。'+date(t.until)+' 前未确认会自动还原。','warning')}
  <div class="toolbar wrap">${action(t.ready?'保留网卡配置':'应用中…','link-keep','check','primary compact',t.ready?'':'disabled')}${action('还原','link-restore','undo','compact')}</div>
 </div>`:''
 return trial+(d.warning?hint(d.warning,'warning'):'')+((d.items||[]).map((item,i)=>{
  const c=item.config
  return `<div class="card stack net-device">
   <div class="space-between wrap"><div class="line"><span class="mini-icon">${icon(item.wireless?'wifi':'network',22)}</span><div class="stack-info"><b>${esc(item.name)}</b><small>${esc([item.driver,item.mac].filter(Boolean).join(' · '))}</small></div></div>
    <div class="line wrap">${pill(item.up?(item.speed?item.speed+' Mbps':'已连接'):'未连接',item.up?'green':'gray')}${item.blocked?'':action('配置网卡','link-edit','settings','compact',`data-index="${i}" ${t?'disabled':''}`)}</div></div>
   ${line(item.spare?'待启用':methods[c.mode]||'当前地址',(item.addresses||[]).join(' · ')||'未分配')}
   ${line('网关',item.gateway||'未设置')}
   ${line('MTU 与优先级',item.mtu+' · '+(c.metric||'自动'))}
   ${c.dns?.length?line('网卡 DNS',c.dns.join(' · ')):''}
   ${item.spare?hint('安装时未选择此网口。配置后可与主网卡同时使用。'):''}
   ${item.blocked?`<small>${esc(item.blocked)}</small>`:''}</div>`
 }).join('')||hint('没有可显示的网卡。'))
}
async function linkAction(w,d,act,i){
 const t=d.trial,item=d.items?.[i]
 if(act==='link-edit'&&!t&&item&&!item.blocked){
  const c=item.config
  return w.dialog('网卡配置 · '+item.name,
   (item.spare?hint('建议使用独立网段。仅连接存储网络时选择静态地址，网关留空。DHCP 默认使用较低的路由优先级。'):'')+
   select('地址分配','mode',methods,c.mode)+
   `<div class="grid2 link-static">${field('IPv4 与前缀长度','address',c.address||'','text','placeholder="192.168.1.20/24" maxlength="18"')}${field('默认网关（可选）','gateway',c.gateway||'','text','placeholder="192.168.1.1" maxlength="15"')}</div>`+
   `<div class="grid2">${field('路由优先级 · 越小越优先','metric',c.metric||'','number','min="0" max="65535" placeholder="自动"')}${field('MTU','mtu',c.mtu||'','number','min="1280" max="9216" placeholder="自动"')}</div>`+
   field('网卡 DNS 地址，用空格分隔','dns',(c.dns||[]).join(' '),'text','maxlength="200" placeholder="最多四个地址"')+
   check('接收 IPv6 路由通告','ipv6',c.ipv6)+
   hint('修改地址可能中断访问。请记下新地址，重新登录后在系统设置 → 网络 → 网卡中确认。120 秒内未确认会还原。','warning'),
   {wide:true,ok:'试用 120 秒',ready:form=>{
     const f=form.elements
     const sync=()=>{
      const auto=f.mode.value==='dhcp'
      $('.link-static',form).hidden=auto
      f.gateway.disabled=f.address.disabled=auto
      f.address.required=!auto
     }
     f.mode.onchange=sync;sync()
    },submit:x=>hostAction({op:'interfaces',action:'try',name:item.name,token:item.token,link:{
      mode:x.mode,address:x.address?.trim()||'',gateway:x.gateway?.trim()||'',metric:+x.metric,mtu:+x.mtu,
      dns:x.dns.split(/[\s,，]+/).filter(Boolean),ipv6:!!x.ipv6
    }})})
 }
 if(t&&(act==='link-keep'||act==='link-restore')){
  const keep=act==='link-keep'
  return w.dialog(keep?'保留网卡配置':'还原网卡配置',line(t.name,t.config.address||'DHCP')+
   hint(keep?'请确认管理入口和常用网络服务均正常。保存后重启仍生效。':'将重新加载已保存的网卡配置，当前连接可能中断。','warning'),{
    ok:keep?'保留':'还原',submit:()=>hostAction({op:'interfaces',action:keep?'keep':'restore',name:t.name,token:t.id})})
 }
}

export function controlPane(w,op,refresh){
 let data,seq=0,error='',tab='input'
 const html=()=>{
  if(state.me.remote)return hint('请在 NAS 本地管理地址登录后修改此项。')
  if(error)return hint(error,'warning')
  if(!data)return loading()
  return op==='interfaces'?interfaces(data):firewall(data,tab)
 }
 const load=async()=>{
  if(state.me.remote||w.closed)return
  const version=++seq
  try{
   const d=(await hostInfo(op))[op]
   if(version!==seq||w.closed)return
   if(!error&&JSON.stringify(data)===JSON.stringify(d))return
   data=d;error='';refresh()
  }catch(e){
   if(version===seq&&!w.closed){
    if(data?.trial){notice('等待主机重新连接，未确认的设置将自动还原',true);return}
    error=e.message;refresh()
   }
  }
 }
 const act=async(name,b)=>{
  if(!data||state.me.remote)return
  if(name==='fw-tab'){tab=b.dataset.section;refresh();return}
  if(name==='fw-install'&&op==='firewall'&&!data.available)return installFeature(w,'nftables',load)
  if(name==='fw-refresh')return load()
  const i=Number(b.dataset.index),fn=op==='interfaces'?linkAction:firewallAction
  const result=await fn(w,data,name,i,tab)
  if(!result||w.closed)return
  seq++
  data=result[op];error='';refresh()
  notice(op==='firewall'?(data.trial?'请在 120 秒内确认防火墙策略':'已更新防火墙策略'):data.trial?'请在 120 秒内确认网卡设置':name==='link-keep'?'已保留网卡配置':'已请求还原网卡配置')
 }
 return {html,load,act,tick:()=>data?.trial?load():undefined}
}
