import {$,state,hostInfo,hostAction,esc,field,select,check,action,tool,icon,loading,hint,badge,pill,date,notice} from './core.js'

const direction={accept:'放行',drop:'丢弃'}
const protocol={tcp:'TCP',udp:'UDP',any:'全部协议'}
const line=(label,value)=>`<div class="net-row"><span>${esc(label)}</span><strong class="selectable">${esc(value||'—')}</strong></div>`
const describe=r=>`${r.source||'所有来源'} · ${protocol[r.protocol]} ${r.port||''}${r.end>r.port?'–'+r.end:''}`
function firewall(d){
 const rules=d.rules||[]
 const disabled=d.available?'':'disabled'
 return `<div class="card stack firewall-status">
  <div class="space-between wrap"><div class="line"><h2>入站防火墙</h2>${pill(d.active?'运行中':d.enabled?'未生效':'已关闭',d.active?'green':d.enabled?'red':'gray')}</div>${action('调整策略','fw-settings','settings','compact',disabled)}</div>
  ${d.warning?hint(d.warning,'warning'):''}
  ${line('未命中规则时',direction[d.default])}
  ${line('强制放行 · SSH 与网页','TCP '+d.protected.join('、'))}
  <small>依次匹配下方规则，首条生效。回环、已建立的连接、ICMP、地址分配和虚拟网桥解析优先放行。仅管理本机入站流量。</small>
  ${!d.available?hint('缺少 nftables，请在软件包中安装。','warning'):''}
 </div>
 <div class="card stack">
  <div class="space-between wrap"><h2>来源与端口 · ${rules.length}</h2>${action('新增规则','fw-add','plus','primary compact',rules.length>=128?'disabled':disabled)}</div>
  <div class="ordered-rules">${rules.map((r,i)=>{
   const tag=`data-index="${i}" ${disabled}`
   return `<div class="line wrap fw-rule" data-rule="${i}"><span>${i+1}</span>${badge(direction[r.action],r.action==='accept'?'green':'red')}
   <span class="grow selectable">${esc(describe(r))}</span>
   <div class="toolbar">${tool('up','上移','fw-up',tag+(i?'':' disabled'))}${tool('down','下移','fw-down',tag+(i+1===rules.length?' disabled':''))}
   ${tool('edit','编辑规则','fw-edit',tag)}${tool('trash','移除规则','fw-remove',tag)}</div></div>`
  }).join('')||'<small>尚未添加规则。可先为共享服务和虚拟机映射设置放行规则，再启用防火墙。</small>'}</div>
 </div>`
}
async function firewallAction(w,d,act,i){
 const rules=(d.rules||[]).slice()
 const next={enabled:d.enabled,default:d.default,rules}
 const save=()=>hostAction({op:'firewall',action:'save',token:d.token,firewall:next})
 if(act==='fw-settings'){
  return w.dialog('入站防火墙',check('启用防火墙','enabled',d.enabled)+
   select('默认动作','default',{drop:'丢弃 · 只放行指定来源或端口',accept:'放行 · 仅丢弃指定流量'},d.default)+
   hint('默认丢弃时，需为 SMB、NFS、端口映射等服务添加放行规则。管理网页和 SSH 始终放行，登录仍需验证身份。','warning'),
   {ok:'应用策略',submit:x=>{next.enabled=!!x.enabled;next.default=x.default;return save()}})
 }
 const r=rules[i]
 if(act!=='fw-add'&&!r)return
 if(act==='fw-edit'||act==='fw-add'){
  const existing=r||{action:'accept',protocol:'tcp'}
  const body=`<div class="grid2">${select('动作','action',direction,existing.action)}${select('协议','protocol',protocol,existing.protocol)}</div>`+
    field('来源 IP 或网段，留空匹配全部来源','source',existing.source||'','text','placeholder="192.168.1.0/24 或 2001:db8::/64" maxlength="48"')+
    `<div class="grid2">${field('目标端口','port',existing.port||'','number','min="1" max="65535" placeholder="例如 445"')}${field('结束端口','end',existing.end||'','number','min="1" max="65535" placeholder="单端口可留空"')}</div>`+
    hint('来源与端口至少填写一项。填写网段时请使用网络地址。'+(d.active?'保存后立即生效。':'防火墙关闭时仅保存规则。'))
  return w.dialog(r?'编辑入站规则':'新增入站规则',body,{
    ok:'保存规则',ready:form=>{
     const f=form.elements
     const sync=()=>{f.port.disabled=f.end.disabled=f.protocol.value==='any'}
     f.protocol.onchange=sync;sync()
    },
    submit:x=>{
     const rule={action:x.action,source:x.source.trim(),protocol:x.protocol,port:Number(x.port||0),end:Number(x.end||0)}
     if(!rule.source&&!rule.port)throw Error('请指定来源地址或目标端口')
     rules[r?i:rules.length]=rule
     return save()
    }})
 }
 if(!['fw-remove','fw-up','fw-down'].includes(act))return
 const remove=act==='fw-remove',j=i+(act==='fw-up'?-1:1)
 if(!remove&&!rules[j])return
 return w.dialog(remove?'移除入站规则':'调整匹配顺序',
  line('第 '+(i+1)+' 条 · '+direction[r.action],describe(r))+
  (remove?'':line('移动至','第 '+(j+1)+' 条'))+hint(d.active?'保存后立即生效。':'防火墙关闭时仅保存规则。','warning'),
  {danger:remove,ok:remove?'移除':'移动',submit:()=>{
   rules.splice(i,1)
   if(!remove)rules.splice(j,0,r)
   return save()
  }})
}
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
 let data,seq=0,error=''
 const html=()=>{
  if(state.me.remote)return hint('请在 NAS 本地管理地址登录后修改此项。')
  if(error)return hint(error,'warning')
  if(!data)return loading()
  return op==='interfaces'?interfaces(data):firewall(data)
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
    if(data?.trial){notice('等待网卡重新连接，未确认的设置将自动还原',true);return}
    error=e.message;refresh()
   }
  }
 }
 const act=async(name,b)=>{
  if(!data||state.me.remote)return
  const i=Number(b.dataset.index),fn=op==='interfaces'?linkAction:firewallAction
  const result=await fn(w,data,name,i)
  if(!result||w.closed)return
  seq++
  data=result[op];error='';refresh()
  notice(op==='firewall'?'已更新防火墙策略':data.trial?'请在 120 秒内确认网卡设置':name==='link-keep'?'已保留网卡配置':'已请求还原网卡配置')
 }
 return {html,load,act,tick:()=>data?.trial?load():undefined}
}
