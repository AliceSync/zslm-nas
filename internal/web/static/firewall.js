import {outboundPlan} from './network.js'
import {$,api,hostAction,esc,field,select,check,action,tool,hint,badge,pill,date,bytes} from './core.js'

const verdict={accept:'放行',drop:'丢弃'}
const protocols={tcp:'TCP',udp:'UDP',icmp:'ICMPv4','ipv6-icmp':'ICMPv6',any:'全部协议'}
const sections={input:'入站',output:'出站',groups:'地址组',protected:'受保护规则',hits:'命中记录'}
const line=(label,value)=>`<div class="net-row"><span>${esc(label)}</span><strong class="selectable">${esc(value||'—')}</strong></div>`
const range=(a,b)=>a?':'+a+(b>a?'–'+b:''):''
const describe=r=>(r.device?r.device+' · ':'')+protocols[r.protocol]+' · '+(r.source||'任意来源')+range(r.sport,r.sportEnd)+' → '+(r.destination||'任意目标')+range(r.port,r.end)+(r.log?' · 日志':'')
const mode=(d,output)=>!d.enabled||!(output?d.output:!d.inputOff)?'关闭':verdict[output?d.outputDefault||'accept':d.default]
const brief=d=>`入站 ${mode(d,false)} · 出站 ${mode(d,true)} · ${d.rules?.length||0} 条规则`
const rulesFor=(rules,tab)=>rules.map((r,i)=>({...r,i})).filter(r=>(r.direction||'input')===tab)
function diff(t,d){
 const a=t.previous.rules||[],b=d.rules||[]
 const rows=[]
 for(let i=0;i<Math.max(a.length,b.length);i++){
  const format=r=>r?sections[r.direction||'input']+' · '+verdict[r.action]+' '+describe(r):'无'
  const x=format(a[i]),y=format(b[i])
  if(x!==y)rows.push(line('规则 '+(i+1),x+' → '+y))
 }
 if(JSON.stringify(t.previous.groups||[])!==JSON.stringify(d.groups||[]))rows.push(line('地址组','已修改，查看地址组核对生效范围'))
 return `<details><summary>本次变更</summary>${line('此前',brief(t.previous))}${line('当前',brief(d))}${rows.join('')}</details>`
}
function warnings(rows,d){
 const conflicts=[]
 for(const [i,r] of rows.entries()){
  const prior=rows.slice(0,i).find(a=>
   (!a.source||a.source===r.source||a.source==='0.0.0.0/0'&&/^\d+\./.test(r.source||''))&&(!a.destination||a.destination===r.destination)&&(!a.device||a.device===r.device)&&
   (a.protocol==='any'||a.protocol===r.protocol)&&(!a.port||r.port>=a.port&&(r.end||r.port)<=(a.end||a.port))&&
   (!a.sport||r.sport>=a.sport&&(r.sportEnd||r.sport)<=(a.sportEnd||a.sport)))
  if(prior)conflicts.push('第 '+(r.i+1)+' 条可能已由第 '+(prior.i+1)+' 条覆盖')
  if(r.direction!=='output'&&r.action==='drop'&&r.protocol==='tcp'&&r.port&&d.protected.some(p=>p>=r.port&&p<=(r.end||r.port)))conflicts.push('第 '+(r.i+1)+' 条包含受保护的管理端口')
 }
 return conflicts.length?hint(conflicts.slice(0,6).join('。'),'warning'):''
}

export function firewall(d,tab){
 const rules=d.rules||[],groups=d.groups||[],rows=rulesFor(rules,tab)
 const t=d.trial,disabled=d.available&&!t?'':'disabled'
 const status=`<div class="card stack firewall-status">
  <div class="space-between wrap"><div class="line"><h2>主机防火墙</h2>${pill(d.active?'运行中':d.enabled?'未生效':'已关闭',d.active?'green':d.enabled?'red':'gray')}</div>${action('调整策略','fw-settings','settings','compact',disabled)}</div>
  ${d.warning?hint(d.warning,'warning'):''}
  ${line('默认动作',brief(d))}${line('强制放行 · SSH 与网页','TCP '+d.protected.join('、'))}
  ${t?hint('策略正在试用。请重新打开管理页验证连接，'+date(t.until)+' 前未确认将自动还原。','warning')+diff(t,d)+
   `<div class="toolbar wrap">${action('保留策略','fw-keep','check','primary compact')}${action('还原','fw-restore','undo','compact')}</div>`:''}
  ${!d.available?action('安装 nftables','fw-install','download','compact primary'):''}
 </div>
 <div class="tabs wrap">${Object.entries(sections).map(([k,v])=>`<button class="${k===tab?'active':''}" data-act="fw-tab" data-section="${k}">${v}</button>`).join('')}</div>`
 let content=''
 if(tab==='protected')content=line('管理入口','TCP '+d.protected.join('、'))+line('主机通信','回环、已建立和关联连接')+
  line('地址分配','DHCP、DHCPv6、IPv6 邻居发现')+line('链路维护','路径 MTU、目的不可达、超时等必要 ICMP')+
  line('虚拟网桥','virbr* 与 zv* 上的 DNS 和 DHCP')+
  hint('仅处理主机的输入和输出。虚拟机转发、Docker 映射、其他表及上游网关需单独管理。受保护项优先于普通规则，登录仍需验证。')
 else if(tab==='hits')content=`<div class="space-between wrap"><h2>规则命中</h2>${action('刷新计数','fw-refresh','refresh','compact')}</div>`+
  hint('重新加载策略或管理端口会重置计数。启用日志的规则另写入内核日志，每分钟最多 4 条，突发 3 条。')+
  rules.map((r,i)=>line('#'+(i+1)+' '+sections[r.direction||'input']+' · '+verdict[r.action],d.hits?.[i]?d.hits[i].packets+' 包 · '+bytes(d.hits[i].bytes):'未启用')+`<small class="selectable">${esc(describe(r))}</small>`).join('')
 else if(tab==='groups')content=`<div class="space-between wrap"><h2>地址组 · ${groups.length}</h2>${action('新增地址组','fw-group-add','plus','primary compact',disabled)}</div>`+
   hint('每组使用同一 IP 版本。规则的来源或目标可填 @名称。')+
   groups.map((g,i)=>`<div class="line wrap fw-rule"><b>@${esc(g.name)}</b><span class="grow selectable">${esc(g.addresses.join('、'))}</span>
    ${tool('edit','编辑地址组','fw-group-edit','data-index="'+i+'" '+disabled)}${tool('trash','删除地址组','fw-group-remove','data-index="'+i+'" '+disabled)}</div>`).join('')
 else content=`<div class="space-between wrap"><h2>${sections[tab]}规则 · ${rows.length}</h2>${action('新增规则','fw-add','plus','primary compact',rules.length>=128?'disabled':disabled)}</div>
  <small>从上到下首次匹配生效。受保护流量优先，已有连接不中断。</small>
  ${tab==='output'?'<div class="line wrap">'+action('查看本机出站依赖','fw-paths','network','compact')+'<small>默认丢弃前请核对代理地址、解析器与服务端口。</small></div>':''}
  ${warnings(rows,d)}
  <div class="ordered-rules">${rows.map((r,n)=>{
   const tag=`data-index="${r.i}" ${disabled}`
   return `<div class="line wrap fw-rule" data-rule="${r.i}"><span>${r.i+1}</span>${badge(verdict[r.action],r.action==='accept'?'green':'red')}
   <span class="grow selectable">${esc(describe(r))}</span>
   <div class="toolbar">${tool('up','上移','fw-up',tag+(n?'':' disabled'))}${tool('down','下移','fw-down',tag+(n+1===rows.length?' disabled':''))}
   ${tool('edit','编辑规则','fw-edit',tag)}${tool('trash','移除规则','fw-remove',tag)}</div></div>`
  }).join('')||'<small>尚未添加规则。可在启用防火墙前配置。</small>'}</div>`
 return status+`<div class="card stack">${content}</div>`
}

export async function firewallAction(w,d,act,i,tab){
 const rules=[...(d.rules||[])],groups=[...(d.groups||[])]
 const next={enabled:d.enabled,default:d.default,inputOff:!!d.inputOff,output:!!d.output,outputDefault:d.outputDefault||'accept',groups,rules}
 const save=()=>hostAction({op:'firewall',action:'save',token:d.token,firewall:next})
 const note=d.active?'将试用 120 秒。未确认时自动还原。':'防火墙关闭时仅保存规则。'
 if(act==='fw-paths'||act==='fw-settings'&&!d.trial){
  let plan
  try{plan=outboundPlan((await api('system')).settings)}
  catch{plan=hint('未能读取网络设置。请先在网络页核对代理、直连例外和 DNS 线路。','warning')}
  if(w.closed)return
  if(act==='fw-paths'){await w.view('本机出站依赖',`<div class="stack">${plan}</div>`,{wide:true});return}
  return editSettings(w,d,next,save,plan)
 }
 if(d.trial){
  if(act!=='fw-keep'&&act!=='fw-restore')return
  const keep=act==='fw-keep'
  return w.dialog(keep?'保留防火墙策略':'还原防火墙策略',diff(d.trial,d)+hint(keep?'请确认新连接和所需服务均可用。':'将立即恢复此前的策略。'),{ok:keep?'保留':'还原',submit:()=>hostAction({op:'firewall',action:keep?'keep':'restore',token:d.trial.id})})
 }
 if(act.startsWith('fw-group-')){
  const g=groups[i]
  if(act==='fw-group-remove'&&g)return w.dialog('删除地址组',line('名称','@'+g.name)+hint(note),{ok:'移除',danger:true,submit:()=>{groups.splice(i,1);return save()}})
  return w.dialog(g?'编辑地址组':'新增地址组',field('名称','name',g?.name||'','text','pattern="[a-z][a-z0-9_\\-]{0,23}" required '+(g?'readonly':''))+
   `<label class="field"><span>地址和网段 · 每行一个</span><textarea rows="5" name="addresses" required>${esc((g?.addresses||[]).join('\n'))}</textarea></label>`+hint(note),{
    ok:'保存',submit:x=>{groups[g?i:groups.length]={name:x.name,addresses:x.addresses.trim().split(/[\s,，]+/)};return save()}
   })
 }
 const r=rules[i]
 if(act!=='fw-add'&&!r)return
 if(act==='fw-edit'||act==='fw-add'){
  const v=r||{action:'accept',protocol:'tcp'}
  const num=(label,name)=>field(label,name,v[name]||'','number','min="1" max="65535"')
  const ip=(label,name)=>field(label,name,v[name]||'','text','placeholder="IP、CIDR 或 @地址组" maxlength="48" list="fw-groups"')
  const body=`<datalist id="fw-groups">${groups.map(g=>`<option value="@${esc(g.name)}"></option>`).join('')}</datalist>
    <div class="grid2">${select('动作','action',verdict,v.action)}${select('协议','protocol',protocols,v.protocol)}
    ${ip('来源地址','source')}${ip('目标地址','destination')}
    ${num('目标端口','port')}${num('目标结束端口','end')}
    ${num('源端口','sport')}${num('源结束端口','sportEnd')}</div>`+
    field(tab==='output'?'出口网卡':'入口网卡','device',v.device||'','text','maxlength="15" placeholder="留空匹配任意网卡"')+
    check('记录匹配日志（限速）','log',v.log)+hint('地址和端口留空表示任意。'+note)
  return w.dialog((r?'编辑':'新增')+sections[tab]+'规则',body,{
    ok:'保存规则',ready:form=>{
     const f=form.elements,sync=()=>{for(const k of ['port','end','sport','sportEnd'])f[k].disabled=!['tcp','udp'].includes(f.protocol.value)}
     f.protocol.onchange=sync;sync()
    },
    submit:x=>{
     const rule={direction:tab,action:x.action,source:x.source.trim(),destination:x.destination.trim(),protocol:x.protocol,device:x.device.trim(),log:!!x.log}
     for(const key of ['port','end','sport','sportEnd'])rule[key]=Number(x[key]||0)
     rules[r?i:rules.length]=rule
     return save()
    }})
 }
 if(!['fw-remove','fw-up','fw-down'].includes(act))return
 const items=rulesFor(rules,tab),n=items.findIndex(x=>x.i===i)
 const remove=act==='fw-remove',j=items[n+(act==='fw-up'?-1:1)]?.i
 if(!remove&&j==null)return
 return w.dialog(remove?'移除'+sections[tab]+'规则':'调整匹配顺序',
  line('第 '+(i+1)+' 条 · '+verdict[r.action],describe(r))+
  (remove?'':line('移动至','第 '+(j+1)+' 条'))+hint(note,'warning'),
  {danger:remove,ok:remove?'移除':'移动',submit:()=>{
   if(remove)rules.splice(i,1)
   else [rules[i],rules[j]]=[rules[j],rules[i]]
   return save()
  }})
}

function editSettings(w,d,next,save,plan){
  return w.dialog('主机防火墙',check('启用防火墙','enabled',d.enabled)+
   `<div class="grid2"><div>${check('管理入站','input',!d.inputOff)}${select('入站默认动作','default',verdict,d.default)}</div>
    <div>${check('管理出站','output',d.output)}${select('出站默认动作','outputDefault',verdict,next.outputDefault)}</div></div>`+
   hint('生效后试用 120 秒。管理网页和 SSH 强制放行。入站默认丢弃时，请为共享服务添加放行规则。','warning')+
   `<div class="fw-deps" hidden>${hint('请先允许下列出站目标和协议。使用专用代理的服务必须允许对应代理的 IP 和端口。','warning')+
   '<details><summary>本机出站依赖</summary><div class="stack">'+plan+'</div></details>'}${check('已核对出站依赖','reviewed')}</div>`,
   {ok:'应用策略',ready(form){
    const f=form.elements
    const sync=()=>$('.fw-deps',form).hidden=!(f.enabled.checked&&f.output.checked&&f.outputDefault.value==='drop')
    form.addEventListener('change',sync);sync()
   },submit:x=>{
    if(x.enabled&&!x.input&&!x.output)throw Error('请至少启用一个方向')
    if(x.enabled&&x.output&&x.outputDefault==='drop'&&!x.reviewed)throw Error('请先核对出站依赖')
    Object.assign(next,{enabled:!!x.enabled,inputOff:!x.input,output:!!x.output,default:x.default,outputDefault:x.outputDefault})
    return save()
   }})
}
