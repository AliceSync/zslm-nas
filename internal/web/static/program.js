import {action,api,badge,check,date,demo,esc,field,hint,notice,pre,readStatus,serverNow,state} from './core.js'

const active=job=>['queued','installing'].includes(job?.status)
const labels={prepared:'已验证，待安装',expired:'预览过期',queued:'已提交',installing:'正在安装',success:'安装完成',error:'安装失败',interrupted:'上次任务中断'}
const row=(label,value)=>`<div class="space-between wrap"><small>${esc(label)}</small><bdi class="mono-note selectable">${esc(value)}</bdi></div>`

export function programUpdates(w,redraw){
 let status,issue='',seq=0,refreshing=false
 const local=()=>state.me.managed&&!demo()&&!state.me.remote
 async function load(){
  if(!local())return
  const ticket=++seq
  try{
   const data=await readStatus('program',8000)
   if(ticket===seq){status=data;issue=''}
  }catch(e){
   if(ticket===seq)issue=e.message
  }
 }
 function html(){
  if(!state.me.managed||demo())return ''
  if(!local())return hint('安装程序更新需要直接连接本机管理地址。')
  if(!status)return hint(issue||'尚未取得程序包签名信息','warning')
  const j=status.report,waiting=active(j)
  const tag=j?badge(labels[j.status]||'待核实',waiting?'blue':j.status==='success'?'green':j.status==='prepared'?'gray':'orange'):''
  return `<article class="card stack program-panel">
   <div class="space-between wrap"><strong>离线安装程序更新</strong>${tag}</div>
   ${issue?hint('更新状态暂不可用。'+issue,'warning'):''}
   ${status.signer?row('已信任的发布密钥',status.signer):
     hint('尚未固定发布公钥。请先在管理员终端核对公钥指纹，未签名的程序包不能安装。','warning')}
   ${j?row('目标版本','v'+j.version+' · '+j.build)+(j.ended?row('结束时间',date(j.ended)):'')+
    (j.message?hint(j.message,j.status==='success'?'info':'warning'):''):''}
   ${waiting?hint('请勿关机。管理服务将短暂断开，恢复后请重新登录核对构建信息。'):
     '<small>选择同一发行版的安装包、校验清单及签名。系统不会从上传内容中导入公钥。</small>'}
   <div class="toolbar wrap">${waiting?action('刷新状态','program-refresh','refresh','compact'):
    action('选择更新文件','program-upload','upload','compact primary',status.signer&&!issue?'':'disabled')+
    (j&&status.canApply?action('查看已验证的更新','program-apply','info','compact'):'')+
    (j&&['expired','prepared'].includes(j.status)?action('清除预览','program-discard','trash','compact'):'')}
    ${action('发布公钥说明','program-help','info','compact')}</div></article>`
 }
 async function confirm(plan){
  const info=row('当前',state.me.version+' · '+state.me.build?.id)+row('候选',plan.version+' · '+plan.build)+
   row('构建时间',date(plan.at))+row('源码修订',plan.revision)+row('发布密钥',plan.signer)+row('安装包 SHA-256',plan.sha256)+row('预览有效至',date(plan.expires))
  const ok=await w.dialog('安装已验证的作死Nas更新',info+hint('管理服务和中继将重启，当前连接可能中断。请先保存工作、完成传输并确认可以访问控制台。','warning')+
   check('已确认目标构建并备份重要数据','backup',false,'yes','required'),{
    wide:true,ok:'安装并重启管理服务',progress:'正在提交…',
    submit:()=>{
     if(serverNow()>=Date.parse(plan.expires))throw Error('更新预览已过期')
     return api('program',{action:'install',id:plan.id})
    }
   })
  if(ok){
   status={...status,report:ok.report,canApply:false}
   notice('已提交程序更新。服务恢复后请重新登录核对构建信息。')
  }
  await load()
  redraw()
 }
 async function act(op){
  if(op==='program-help')return w.view('固定可信的发布公钥',
   hint('向维护者取得 Ed25519 发布公钥文件和独立公布的 SHA256 指纹。请勿使用 SSH 登录密钥、服务器主机密钥或任何私钥。')+
   pre("ssh-keygen -lf release.pub\nsudo zslm-nas trust-release 'SHA256:…' < release.pub")+
   hint('在服务器上核对指纹并替换省略号。执行成功后刷新本页。发布密钥只能由主机管理员在终端设置。'))
  if(op==='program-upload'){
   const plan=await w.dialog('验证离线更新',
    hint('三个文件合计不超过 128 MiB。通过签名验证后会显示待安装的版本和构建。')+
    field('安装包 · zslm-nas-版本-install-amd64.tar.gz','kit','','file','required accept=".gz"')+
    field('SHA256SUMS','SHA256SUMS','','file','required')+
    field('SHA256SUMS.sig','SHA256SUMS.sig','','file','required accept=".sig"'),
    {ok:'验证并预览',progress:'正在上传与验证…',submit:(x,body)=>{
     if([...body.values()].reduce((sum,f)=>sum+f.size,0)>128*1024*1024)throw Error('更新文件超过 128 MiB')
     return api('program',body,{method:'PUT',raw:true})
    }})
   if(plan&&!w.closed)return confirm(plan)
   return
  }
  const job=status?.report
  if(op==='program-apply'&&job&&status.canApply)return confirm(job)
  if(op==='program-discard'&&job){
   const ok=await w.dialog('清除更新预览',hint('将清除 '+job.build+' 的临时安装文件。已安装的系统不受影响。'),{
    ok:'清除预览',submit:()=>api('program',{action:'discard',id:job.id})})
   if(!ok)return
  }
  await load();redraw()
 }
 async function tick(){
  if(refreshing||!local()||!active(status?.report))return
  refreshing=true
  try{await load();redraw()}finally{refreshing=false}
 }
 return {html,act,load,tick}
}
