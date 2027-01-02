import {$,api,readStatus,action,field,hint,esc,check,loading,notice,bytes,serverNow} from './core.js'

const features={
 docker:['Docker','docker.io docker-cli skopeo','安装后 Docker 会管理自己的转发和 NAT 规则。请核对虚拟网络、网段和防火墙。'],
 zfs:['OpenZFS','linux-headers-amd64 zfs-dkms zfsutils-linux','安装内核头文件并编译模块，过程可能较长。启用安全启动时还需核对模块签名。'],
 nftables:['主机防火墙','nftables','安装 Debian 的 nftables 工具，安装完成后可在此启用和调整防火墙。'],
 ups:['USB UPS','nut-server','安装 NUT 的 USB 驱动后，在这里选择 UPS。'],
 smb:['SMB','samba samba-common-bin','安装 Samba 后，还需为共享目录配置授权。'],
 nfs:['NFS','nfs-kernel-server','安装 NFS 服务器后，还需指定客户端和导出目录。'],
 ftp:['FTP','vsftpd openssl','安装 vsftpd 及证书工具后，还需配置 FTPS 和目录授权。'],
 vm:['虚拟机','libvirt-daemon-system libvirt-daemon-driver-qemu libvirt-clients qemu-system-x86 qemu-utils ovmf passt dnsmasq-base','安装 QEMU、libvirt、UEFI 固件及虚拟网络组件。'],
 ovmf:['UEFI 固件','ovmf','为新建虚拟机提供 UEFI 启动。'],
 passt:['用户态 NAT','passt','为虚拟网卡提供端口映射。'],
 dhcp:['虚拟网络 DHCP','dnsmasq-base','为隔离网络提供 DHCP 与 DNS。'],
 xfs:['XFS','xfsprogs','为单盘和 Linux MD 阵列提供 XFS 文件系统工具。'],
 smart:['SMART 检测','smartmontools','读取受支持硬盘的健康数据并安排自检。']
}

// Keep the owner window, progress and confirmation together. The privileged
// worker is independent of this dialog. Closing it leaves the job visible
// under Packages and its single-use preview bound to the same session.
export async function installFeature(w,feature,reload){
 if(!Object.hasOwn(features,feature))throw Error('未知组件')
 const [name,names,description]=features[feature]
 const {liveReport,stopMaintenance,changes}=await import('./appliance.js')
 const host=await readStatus('system')
 if(w.closed||w.layers.length)return
 if(!host.trustedSources||host.trialId)throw Error('请先核对受管 HTTPS 软件源并结束网络试用')
 const chosen=names.split(' ')
 const matches=plan=>plan&&!plan.selection.upgrade&&!plan.selection.remove&&plan.selection.names.join(' ')===names
 let result=host.report
 let timer,submitting=false,stopping=false
 const active=()=>['queued','running'].includes(result.status)
 const already=matches(result.plan)&&serverNow()<Date.parse(result.plan.until)
 if(active()&&result.targets?.join(' ')!==names)throw Error('已有维护任务在执行。请在「软件包」查看任务状态。')
 if(!active()&&!already){
  const ready=await w.dialog('安装 '+name,field('Debian 服务组件','names',names,'text','readonly')+
   hint(description)+hint('先核对 Debian 签名索引，再列出安装范围。确认计划后才会安装。'),
   {wide:true,ok:'生成预览',submit:()=>api('system',{action:'package-plan',selection:{names:chosen}})})
  if(!ready||w.closed)return
  result=ready.report
 }
 if(w.closed)return
 let updated=false
 await w.dialog(name+' · 组件安装','<div class="stack feature-package">'+loading()+'</div>',{
  wide:true,ok:'',cancel:'关闭',ready:form=>{
   const body=$('.feature-package',form)
   const error=$('.form-error',form)
   const schedule=()=>{
    clearTimeout(timer)
    if(body.isConnected&&active())timer=setTimeout(poll,2500)
   }
   const draw=()=>{
    if(!body.isConnected)return
    const p=result.plan,open=$('.job-trace',body)?.open
    const pre=$('.job-trace pre',body),scroll=pre?.scrollTop||0
    const atEnd=!pre||pre.scrollHeight-scroll-pre.clientHeight<8
    if(result.kind==='package-apply'&&!active())updated=true
    const reviewing=matches(p)&&result.status==='ok'
    body.innerHTML=`<strong class="selectable">${esc(names)}</strong>
     <p>${esc(result.message||'正在读取任务')}</p>${liveReport(result)}
     ${reviewing?changes(p.changes)+(p.installedBytes?'<small>展开总量 '+bytes(p.installedBytes)+'</small>':'')+
       hint('将以系统权限安装以上软件包，部分服务可能重新启动。','warning')+
       check('我已核对所有变更','accept',false)+action('确认安装','applyComponent','check','primary','disabled'):''}
     ${active()?'<small>可关闭此窗口，在「系统设置 → 软件包」继续查看进度或核对计划。</small>':''}`
    if(open&&$('.job-trace',body)){
     $('.job-trace',body).open=true
     const log=$('.job-trace pre',body)
     log.scrollTop=atEnd?log.scrollHeight:scroll
    }
    const accept=$('[name=accept]',body),apply=$('[data-act=applyComponent]',body)
    if(accept)accept.onchange=()=>{apply.disabled=!accept.checked}
    $('footer [data-act=close]',form).textContent=active()?'转到后台':'关闭'
   }
   async function poll(){
    if(!body.isConnected||!active())return
    if(stopping||submitting){schedule();return}
    const id=result.id
    try{
     const current=await readStatus('system?view=progress',12000)
     if(!body.isConnected||result.id!==id||stopping)return
     error.textContent=''
     if(current.id!==id){
      result={message:'已有其他任务，请在「软件包 → 任务记录」核对原任务。'}
      updated=true
     }else result=current
     draw()
    }catch(e){error.textContent='暂时无法读取进度，将自动重试。'+e.message}
    finally{schedule()}
   }
   body.onclick=async e=>{
    const b=e.target.closest('[data-act]')
    if(!b||stopping||submitting)return
    try{
     error.textContent=''
     if(b.dataset.act==='applyComponent'&&matches(result.plan)&&$('[name=accept]',body)?.checked){
      if(serverNow()>=Date.parse(result.plan.until))throw Error('预览已过期，请关闭并重新生成')
      submitting=true;b.disabled=true
      const next=await api('system',{action:'package-apply',planId:result.plan.id})
      result=next.report
     }else if(b.dataset.act==='stopMaintenance'&&active()){
      stopping=true
      const next=await stopMaintenance(result.id,w)
      if(next)result=next.report
     }else return
     draw()
    }catch(e){error.textContent=e.message;b.disabled=false}
    finally{submitting=stopping=false;schedule()}
   }
   draw()
   schedule()
  }
 })
 clearTimeout(timer)
 if(w.closed)return
 if(active()||submitting)notice('任务在后台执行，可在系统设置的「软件包」中继续查看')
 if(updated||result.status==='ok'&&!result.plan)await reload?.()
}
