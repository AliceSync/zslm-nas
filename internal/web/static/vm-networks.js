import {$,$$,action,attempt,check,esc,field,hint,hostAction,hostInfo,notice,prompts,select,tool} from './core.js'
const {dialog}=prompts('vm')
const models={virtio:'VirtIO',e1000e:'Intel E1000E',rtl8139:'Realtek 8139'}
const types={nat:'NAT',isolated:'隔离',route:'路由'}
const descriptions={
 nat:'客户机共用主机的外部连接。若要映射入站端口，可添加一张用户态 NAT 网卡。',
 isolated:'同网客户机与宿主机可以互访，网桥不转发至外网。需要完全离线时，请移除网卡。',
 route:'直接路由，不转换源地址。请在上游路由器将此网段指向 NAS，并检查访问规则。'
}
const sendNet=(name,op,token,network)=>hostAction({op:'vm-network',name,action:op,token,network})
const modeHint=mode=>hint(descriptions[mode],mode==='route'?'warning':'info')
const rows=list=>`<dl class="kv">${list.map(([name,value])=>`<dt>${esc(name)}</dt><dd>${esc(value)}</dd>`).join('')}</dl>`
function editNetwork(n){
 return dialog(n?'编辑虚拟网络':'创建虚拟网络',`<div class="stack">
  <div class="form-grid pair">${field('网络名称','netName',n?.name||'','text','maxlength="31" required pattern="[a-z][a-z0-9_\\-]{0,30}" placeholder="work" '+(n?'readonly':''))}
  ${select('转发模式','mode',types,n?.mode||'nat')}</div>
  <div data-description></div>
  <div class="form-grid pair">${field('IPv4 网段','subnet',n?.subnet||'10.61.0.0/24','text','required maxlength="18"')}
  ${field('网关','gateway',n?.gateway||'10.61.0.1','text','required maxlength="15"')}</div>
  ${check('通过 DHCP 分配地址','dhcp',!n||!!n.start)}
  <div class="form-grid pair" data-dhcp>${field('起始地址','start',n?.start||'10.61.0.10','text','required maxlength="15"')}
  ${field('结束地址','end',n?.end||'10.61.0.220','text','required maxlength="15"')}</div>
  <small>使用与现有网络无重叠的私有网段。保存后先启动网络，再到虚拟机硬件中接入。</small></div>`,
  {ok:n?'保存':'创建',ready:form=>{
    const update=()=>{
     $('[data-description]',form).innerHTML=modeHint(form.elements.mode.value)
     const off=!form.elements.dhcp.checked
     $('[data-dhcp]',form).hidden=off
     form.elements.start.disabled=form.elements.end.disabled=off
    }
    form.elements.mode.onchange=form.elements.dhcp.onchange=update
    update()
   },submit:x=>sendNet(x.netName,n?'edit':'create',n?.token,{mode:x.mode,subnet:x.subnet,gateway:x.gateway,start:x.start||'',end:x.end||''})})
}
async function networkSettings(){
 const {vmNets:set}=await hostInfo('vm-networks')
 let selected
 const errors=(set.warnings||[]).map(s=>hint(s,'warning')).join('')
 const controls=action('新建网络','new-net','plus','tint compact')
 const done=await dialog('虚拟网络',`<div class="stack">
   <div class="space-between"><strong>受管网络</strong>${controls}</div>
   ${errors}<div class="tabs" data-net-list></div>
   <div class="stack" data-net-detail></div>
  </div>`,{wide:true,ok:'应用',cancel:'关闭',ready:form=>{
  const list=$('[data-net-list]',form),details=$('[data-net-detail]',form)
  const items=set.items||[]
  function choose(n){
   selected=n
   $('.form-error',form).textContent=''
   list.innerHTML=items.map((net,i)=>`<button type="button" data-index="${i}" class="${net===n?'active':''}">${esc(net.name)}</button>`).join('')
   const submit=$('[type=submit]',form)
   if(!n){details.innerHTML=hint('可创建 NAT、路由或隔离网络。');submit.disabled=true;return}
   const choices={'':'选择操作'}
   if(!n.active)choices.start='启动网络'
   if(n.autostart)choices.disable='关闭开机启动'
   else if(n.active)choices.enable='开启开机启动'
   if(n.active&&!n.ports)choices.stop='停止网络'
   const extra=n.name==='default'?'':`<div class="toolbar">${action('编辑网段和 DHCP','edit-net','edit','compact',n.active?'disabled':'')}${action('删除网络','delete-net','trash','compact danger',n.active||n.autostart?'disabled':'')}</div>`
   details.innerHTML=rows([['模式',types[n.mode]],['状态',n.active?'运行中':'已停止'],['开机启动',n.autostart?'已开启':'已关闭'],['网段',n.subnet],['网关',n.gateway],['DHCP',n.start?n.start+' – '+n.end:'已关闭'],['虚拟网桥',n.bridge],['已连接网卡',String(n.ports)]])+
    modeHint(n.mode)+extra+
    (n.ports?hint('请先关闭占用该网络的虚拟机，再停止网络。'):n.active&&extra?'<small>停止网络后可编辑，删除前还需关闭开机启动。</small>':'')+
    select('操作','netAction',choices,'','required')
   submit.disabled=Object.keys(choices).length===1
  }
  function changed(result){
   if(!result)return
   const n=result.vmNetwork
   const current=items.indexOf(selected)
   if(n&&n.name!==selected?.name)items.push(n)
   else if(n)items[current]=n
   else items.splice(current,1)
   choose(n||items[0])
   notice(n?'已保存网络 '+n.name:'网络已删除')
  }
  list.onclick=e=>{if(e.target.dataset.index)choose(items[+e.target.dataset.index])}
  $('[data-act=new-net]',form).onclick=()=>attempt(async()=>changed(await editNetwork()))
  details.onclick=e=>attempt(async()=>{
    const op=e.target.closest('[data-act]')?.dataset.act
    if(op==='edit-net')return changed(await editNetwork(selected))
    if(op==='delete-net'){
     const n=selected
     return changed(await dialog('删除网络 '+n.name,hint('将移除此网络与 DHCP 配置。有关联虚拟机时删除会被拒绝。','warning'),
      {ok:'删除',danger:true,submit:()=>sendNet(n.name,'delete',n.token)}))
    }
  })
  choose(items[0])
 },submit:x=>sendNet(selected.name,x.netAction,selected.token)})
 if(done){
  const n=done.vmNetwork
  notice(n.name+' '+(n.active?'运行中':'已停止')+'，开机启动'+(n.autostart?'已开启':'已关闭'))
 }
}

const connection=source=>!source||source==='default'?'默认 NAT':source==='passt'?'用户态 NAT':source.startsWith('bridge:')?'桥接 · '+source.slice(7):source.slice(5)
function sources(set,value){
 const links={}
 for(const n of set.items||[]){
  const id=n.name==='default'?'default':'vnet:'+n.name
  links[id]=(id==='default'?'默认 NAT':n.name+' · '+types[n.mode])+(n.active?'':'（已停止）')
 }
 if(set.passt)links.passt='用户态 NAT · 可映射端口'
 for(const name of set.bridges||[])links['bridge:'+name]='桥接 · '+name
 if(value&&!links[value])links[value]=connection(value)+'（不可用）'
 return links
}
function otherNIC(a,set){
 const id=a.slot
 return `<div class="vm-nic form-grid" data-nic="${id}">${select('网卡 '+id,'adapter'+id,models,a.model||'virtio')}
  ${select('连接到','source'+id,sources(set,a.source),a.source||'default')}${tool('close','移除网卡','drop-nic')}</div>`
}
function forwarding(p,set,i){
 const ips=Object.fromEntries((set.addresses||[]).map(addr=>[addr,addr==='127.0.0.1'?'127.0.0.1 · 仅主机':addr]))
 if(p.address&&!ips[p.address])ips[p.address]=p.address+'（不可用）'
 return `<div class="vm-forward form-grid" data-forward="${i}">${select('监听地址','addr'+i,ips,p.address||'127.0.0.1')}
  ${select('协议','proto'+i,{tcp:'TCP',udp:'UDP'},p.protocol||'tcp')}
  ${field('主机端口','listen'+i,p.listen||'','number','min="1024" max="65535" required')}
  ${field('客户机端口','guest'+i,p.guest||'','number','min="1" max="65535" required')}
  ${tool('close','移除映射','drop-forward')}</div>`
}
function adapterPane(v,set){
 return `<div class="stack" data-vpage="network" hidden>
  ${(set.warnings||[]).map(s=>hint(s,'warning')).join('')}
  <div class="form-grid pair">${select('主网卡','net',{none:'离线 · 无网卡',...models},v.network?v.nic:'none')}
  ${select('连接到','link',sources(set,v.link||'default'),v.link||'default')}</div>
  <div data-wired class="stack"><div class="stack" data-more-nics>${(v.extraNICs||[]).map(a=>otherNIC(a,set)).join('')}</div>
   <div class="toolbar">${action('添加网卡','add-nic','plus','compact')}</div>
   <small>每张网卡接入一个独立网络。已有的主机网桥可直连局域网。受管网段与 DHCP 在「虚拟网络」中配置。</small>
   <div data-passt class="stack"><div class="space-between"><b>对外映射</b>${action('添加映射','add-forward','plus','compact')}</div>
    <div class="stack" data-bindings>${(v.forwards||[]).map((p,i)=>forwarding(p,set,i)).join('')}</div>
    ${hint('主机需有 IPv4 默认网关，客户机使用 DHCP。映射只随虚拟机运行。选择局域网或公网地址会对相应网络开放客户机服务，请先配置身份验证和防火墙。','warning')}
   </div>
   <div data-passt-tip>${hint(set.passt?'选择或添加「用户态 NAT」网卡可设置 TCP、UDP 对外映射。':'请在虚拟机首页安装端口映射组件 passt。')}</div>
  </div>
  <small data-offline>离线模式移除全部网卡及端口映射。</small>
 </div>`
}
function bindAdapters(form,v,set){
 const more=$('[data-more-nics]',form),bindings=$('[data-bindings]',form),net=form.elements.net,source=form.elements.link
 let serial=(v.forwards||[]).length
 function update(){
  const off=net.value==='none'
  source.disabled=off
  $('[data-wired]',form).hidden=off
  $('[data-offline]',form).hidden=!off
  const passt=!off&&(source.value==='passt'||$$('[name^=source]',more).some(s=>s.value==='passt'))
  $('[data-passt]',form).hidden=!passt
  $('[data-passt-tip]',form).hidden=passt
  for(const el of $$('input,select',bindings))el.disabled=!passt
  $('[data-act=add-nic]',form).disabled=more.childElementCount>=3
  $('[data-act=add-forward]',form).disabled=bindings.childElementCount>=16
 }
 $('[data-act=add-nic]',form).onclick=()=>{
  const slot=[2,3,4].find(i=>!$('[data-nic="'+i+'"]',more))
  const used=[source.value,...$$('[name^=source]',more).map(s=>s.value)]
  const link=Object.keys(sources(set)).find(s=>!used.includes(s))
  if(!link)return notice('请先创建另一个可用网络',true)
  if(slot)more.insertAdjacentHTML('beforeend',otherNIC({slot,source:link},set))
  update()
 }
 $('[data-act=add-forward]',form).onclick=()=>{
  if(bindings.childElementCount>=16)return
  bindings.insertAdjacentHTML('beforeend',forwarding({},set,serial++))
  update()
  $('input',bindings.lastElementChild).focus()
 }
 more.onclick=e=>{const b=e.target.closest('[data-act=drop-nic]');if(b){b.closest('[data-nic]').remove();update()}}
 bindings.onclick=e=>{const b=e.target.closest('[data-act=drop-forward]');if(b){b.closest('[data-forward]').remove();update()}}
 form.addEventListener('change',update)
 update()
}
function readAdapters(x,form){
 if(x.net==='none')return {network:false,nic:'virtio'}
 const extraNICs=$$('[data-nic]',form).map(row=>{
  const slot=Number(row.dataset.nic)
  return {slot,source:x['source'+slot],model:x['adapter'+slot]}
 }).sort((a,b)=>a.slot-b.slot)
 const forwards=$$('[data-forward]',form).filter(row=>x['addr'+row.dataset.forward]).map(row=>{
  const i=row.dataset.forward
  return {address:x['addr'+i],protocol:x['proto'+i],listen:+x['listen'+i],guest:+x['guest'+i]}
 })
 return {network:true,nic:x.net,link:x.link,extraNICs,forwards}
}
function linkDetails(v){
 const nics=v.network?[{slot:1,source:v.link,model:v.nic},...v.extraNICs||[]]:[]
 return rows(nics.map(a=>['网卡 '+a.slot,models[a.model]+' · '+connection(a.source)]).concat((v.forwards||[]).map(p=>[p.protocol.toUpperCase(),p.address+':'+p.listen+' → '+p.guest])))
}
export {networkSettings,connection,adapterPane,bindAdapters,readAdapters,linkDetails}
