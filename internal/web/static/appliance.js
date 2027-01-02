import {prompts,$,$$,state,demo,api,readStatus,serverNow,icon,tile,esc,loading,action,tool,badge,pill,hint,field,select,check,date,bytes,openApp,notice,localDownload} from './core.js'

import {packageList} from './package-ui.js'
import {pageRows} from './pages.js'
import {programUpdates} from './program.js'
import {installFeature} from './feature-packages.js'
import {memoryPane} from './memory.js'
import {addonPane} from './autotask.js'
import {relayPane} from './remote.js'
import {powerPane} from './ups.js'
import {controlPane} from './controls.js'
import {loginProtection} from './protection.js'
import {sharePane} from './shares.js'
import {configurePort} from './ports.js'
import {requestPower} from './reboot.js'
import {networkPage,networkAction,routeLabel} from './network.js'
const {dialog,view}=prompts('system')

const modes={auto:'定时检查并安装更新',notify:'定时检查，由管理员安装',off:'仅手动检查'}
const groups={
 overview:['概览','system',{overview:'主机状态',memory:'虚拟内存'}],
 power:['电源','power',{power:'电源操作',ups:'UPS 不间断电源'}],
 patch:['更新','refresh',{patch:'更新概览',deb:'操作系统更新',schedule:'操作系统更新管理',release:'作死Nas 更新'}],
 software:['软件包','list',{software:'已安装',drivers:'驱动与固件',maintenance:'任务记录'}],
 shares:['共享协议','shares',{shares:'共享协议'}],
 interfaces:['网络','wifi',{interfaces:'网卡',proxy:'系统代理',routes:'服务分流',dns:'DNS',hosts:'域名映射'}],
 access:['安全','shield',{access:'管理入口',protection:'登录防护',firewall:'防火墙',ssh:'管理员 SSH'}],
 remote:['远程访问','cloud',{remote:'远程访问'}],
 addons:['附加组件','plugins',{addons:'附加组件'}],
 about:['关于系统','info',{about:'关于系统'}]
}
function navigation(){
 const sections={}
 for(const [id,[title,glyph,labels]] of Object.entries(groups)){
  if(!state.me.managed&&!['access','remote','addons','about'].includes(id))continue
  const sub={...labels}
  if(!state.me.managed&&id==='access'){delete sub.ssh;delete sub.firewall}
  if(!state.me.managed&&id==='about')sub.release='程序版本'
  if(id==='access'&&state.me.remote)delete sub.protection
  sections[id]={title,glyph,sub}
 }
 const parents=Object.fromEntries(Object.entries(sections).flatMap(([id,g])=>Object.keys(g.sub).map(key=>[key,id])))
 return {sections,parents}
}
function menu(sections,current,selected){
 const nav=Object.entries(sections).map(([id,g])=>`<button class="${current===id?'active':''}" data-act="tab" data-tab="${id}" aria-pressed="${current===id}">${icon(g.glyph,17)}${esc(g.title)}</button>`).join('')
 const {title,sub}=sections[current]
 const subtabs=Object.keys(sub).length<2?'':`<div class="tabs os-tabs">${Object.entries(sub).map(([key,label])=>`<button type="button" class="${selected===key?'active':''}" data-act="tab" data-tab="${key}" aria-pressed="${selected===key}">${esc(label)}</button>`).join('')}</div>`
 return `<aside class="nav">${nav}</aside><div class="page os-pane">
  <div class="space-between"><h2>${esc(title)}</h2><div class="line">${demo()?badge('本机演示 · 不修改系统','gray'):''}${tool('refresh','重新读取','reload')}</div></div>
  ${subtabs}`
}
const stages={queued:'等待执行',running:'正在处理',ok:'已完成',error:'未完成',stopped:'已停止'}
const isBusy=d=>['running','queued'].includes(d.report.status)
const inputKey=value=>field('Ed25519 公钥（可选）','publicKey',value,'text','maxlength="512" placeholder="ssh-ed25519 …" autocomplete="off"')
const title=(text,right='')=>`<div class="space-between wrap"><h2>${esc(text)}</h2><div class="toolbar">${right}</div></div>`
const info=(left,right)=>`<div class="space-between wrap"><span>${esc(left)}</span><strong class="selectable">${esc(right)}</strong></div>`
const weekdays={Mon:'周一',Tue:'周二',Wed:'周三',Thu:'周四',Fri:'周五',Sat:'周六',Sun:'周日'}
const scheduleText=s=>!s?'':(s.days?.length===7?'每天':s.days.map(x=>weekdays[x]).join('、'))+' '+s.at
function releaseCard(r,d){
 if(!r)return ''
 const tag=r.problem?badge('检查失败','orange'):r.available?pill(r.latest===r.current?'发现新构建':'发现新版本','blue'):r.latest?pill('无更新'):badge('尚未检查','gray')
 const releaseLink=(url,text)=>`<a class="btn compact" href="${esc(url)}" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">${esc(text)} ↗</a>`
 return `<div class="card stack">
 ${title('作死Nas · v'+r.current,action(r.running?'正在检查…':'检查版本','release','refresh','compact',r.running?'disabled':''))}
 <small class="selectable">当前构建 ${esc(state.me.build?.id||'本地构建')}${state.me.build?.at?' · '+date(state.me.build.at):''}</small>
 <div class="line wrap">${tag}${r.latest?`<strong>GitHub · v${esc(r.latest)}${r.latestBuild?' · '+esc(r.latestBuild):''}</strong>`:''}<small>${r.checked?'最近检查 '+date(r.checked):'仅获取公开发行版信息'}</small>
 ${r.url&&!demo()?releaseLink(r.url,r.installerURL===r.url?'发行说明与安装包':'发行说明'):''}</div>
 ${r.available&&r.installer!==r.latest?`<div class="line wrap"><small>最新版本未列出完整安装包与校验清单。</small>${r.installerURL&&!demo()?releaseLink(r.installerURL,'查看 v'+r.installer+' 安装包'):''}</div>`:''}
 ${r.problem?hint(r.problem+(r.verified?'。上次成功检查 '+date(r.verified):''),'warning'):''}
 <small>${demo()?'演示结果，不会发起 GitHub 请求。':'检查 AliceSync/zslm-nas 的正式版。不会自动下载或替换程序。'}</small></div>
 ${d&&state.me.managed?`<div class="card stack">${title('作死Nas 更新管理',action('设置检查时间','releaseSettings','settings','compact'))}
 ${info('版本检查',d.settings.schedule?.releases?'每天 '+d.settings.schedule.releaseAt+' · 主机时间':'手动')}
 ${info('GitHub 网络',routeLabel(d.settings,'release'))}
 <small>独立于操作系统更新计划。发现新版时向管理员发送更新通知。</small></div>`:''}`
}
export const changes=list=>`<div class="os-packages change-list">${list.map(p=>info(p.name,(p.from||'新增')+' → '+(p.to||'卸载'))).join('')}</div>`
function overview(d){
 return `<div class="card stack">
 <div class="line wrap">${tile('system',42)}<div class="grow stack-info"><strong>Debian 13 · trixie</strong><small>主机时间 ${esc(d.clock)}</small></div>${d.reboot?badge('需要重启','warm'):pill('主机在线')}</div>
 ${info('软件源',d.trustedSources?'受管 HTTPS 软件源':'来源不匹配，请核对系统配置')}
 ${info('root 远程登录',d.rootLocked?'已禁止':'请检查 SSH 策略')}
 ${d.settings.mode==='off'?'':info('操作系统更新计划',scheduleText(d.settings.schedule))}
 ${info('系统更新',modes[d.settings.mode])}
 <div class="toolbar wrap">${action('系统更新','tab','refresh','compact','data-tab="patch"')}${action('软件包','tab','list','compact','data-tab="software"')}</div></div>`
}
function power(d){
 return `<div class="card stack">${title('电源管理')}
 ${hint(d.reboot?'更新后需要重启。请先确认存储状态和备份，再选择维护窗口。':'操作前请保存工作并关闭虚拟机。系统不会因更新自动重启。',d.reboot?'warning':'info')}
 <div class="line wrap">${action('重启系统','reboot','restart','compact',isBusy(d)?'disabled':'')}${action('关闭系统','poweroff','power','compact',isBusy(d)?'disabled':'')}</div>
 </div>`
}
const phaseLabel={index:'签名索引',plan:'依赖计划',resolve:'文件清单',download:'下载',verify:'校验',install:'安装与配置',remove:'卸载',finish:'检查结果'}
const jobLabels={daily:'操作系统计划更新',driver:'驱动与固件',check:'检查更新',upgrade:'系统更新','package-plan':'软件包预览','package-apply':'软件包变更'}
function jobTrace(r){
 return r.details?.length?`<details class="job-trace"><summary>执行详情 · UTC</summary><pre class="output" tabindex="0" aria-label="维护任务输出">${esc(r.details.join('\n'))}</pre></details>`:''
}
function liveReport(r,canStop=true){
 const active=['queued','running'].includes(r.status)
 const pc=Number.isFinite(r.percent)?Math.min(100,Math.max(0,r.percent)):null
 const worker=active?{dpkg:'dpkg 解包与配置',build:'编译与链接',dkms:'DKMS 内核模块',initramfs:'生成启动文件'}[r.worker]:''
 const cpu=r.cpuMillis>0?'维护服务累计 CPU 用时 '+(r.cpuMillis/1000).toFixed(1)+' 秒':''
 if(!active&&!cpu&&!r.phase&&!r.details?.length)return ''
 const activity=r.activity||r.started
 const gap=Math.max(0,Math.round((serverNow()-Date.parse(activity))/1000))
 const progress=pc==null?'<progress aria-label="等待软件包管理器报告进度"></progress>':`<div class="line"><progress value="${pc}" max="100" aria-label="当前阶段进度"></progress><b>${pc.toFixed(1)}%</b></div>`
 const transfer=r.total>0?`${bytes(r.bytes)} / ${bytes(r.total)}`:''
 const rate=r.phase==='download'&&active?`${bytes(r.rate||0)}/s`:''
 return `<div class="job-info stack">
 ${active?progress:''}
 ${r.phase?`<div class="line wrap">${badge(phaseLabel[r.phase]||r.phase,'gray')}<small>${esc(r.route||'')} ${esc(transfer)} ${esc(rate)}</small></div>`:''}
 ${worker||cpu?`<div class="line wrap">${worker?badge(worker,'blue'):''}<small>${esc(cpu)}</small></div>`:''}
 ${active&&r.current&&r.current!==r.message?`<p class="selectable mono">${esc(r.current)}</p>`:''}
 ${active&&gap>25?hint(`最近 ${gap} 秒未检测到新活动。可能在等待锁、网络或外部程序。请展开执行详情核对。`,'warning'):''}
 ${canStop&&active&&r.id?action(r.stopping?'正在安全停止…':'强制停止','stopMaintenance','stop','compact danger',r.stopping?'disabled':''):''}
 </div>
 ${jobTrace(r)}`
}
export async function stopMaintenance(id,w){
 return (w?.dialog||dialog)('停止维护任务',hint('立即中止下载或检查。安装或卸载期间会等待 dpkg 安全结束，已经完成的变更将保留。请勿关闭电源。','warning'),
  {ok:'停止此任务',danger:true,submit:()=>api('system',{action:'stop-maintenance',jobId:id,confirm:'STOP'})})
}
function jobLabel(j){
 const op=({install:'软件包安装',remove:'软件包卸载',upgrade:'软件包更新'})[j.operation]
 return op&&['package-plan','package-apply'].includes(j.kind)?op+(j.kind==='package-plan'?'预览':''):jobLabels[j.kind]||'系统维护'
}
export {liveReport,stages,jobLabel}
function packageReport(d){
 const report=d.report,p=report.plan,locked=(!d.trustedSources||isBusy(d)||d.trialId)?'disabled':''
 return `<div class="line wrap">${report.status?badge(stages[report.status]||report.status,report.status==='error'?'red':'blue'):badge('尚未检查','gray')}<small>${date(report.finished||report.started)}</small></div>
 <p class="selectable">${esc(report.message||'从 Debian 发行版、常规更新和安全更新源获取已签名的软件包索引。')}</p>
 ${liveReport(report)}
 <div>${action('维护记录','jobHistory','log','compact')}</div>
 ${p?`<div class="line wrap">${badge('计划变更 '+p.changes.length+' 项','orange')}<small>有效期至 ${date(p.until)}</small>${action(p.selection.remove?'核对卸载计划':'核对安装计划','review','list','primary compact',locked)}</div>`:''}`
}
function software(d,packages){
 const r=d.report,active=isBusy(d)
 const show=r.status&&(active||!['daily','check','upgrade'].includes(r.kind))
 let report=''
 if(show&&r.status==='ok'&&!r.plan&&!active){
  report=`<div class="card stack package-outcome">
   <div class="line wrap">${badge(stages.ok)}<span class="grow selectable">${esc(r.message||jobLabel(r))}</span>
   <small>${date(r.finished||r.started)}</small>${action('任务记录','jobHistory','log','compact')}</div>${jobTrace(r)}</div>`
 }else if(show)report=`<div class="card stack current-operation">${packageReport(d)}</div>`
 return report+(active?'':packages.html())
}
function schedule(d){
 return `<div class="card stack">
 ${title('操作系统更新管理',action('更新策略','strategy','settings','compact'))}
 ${info('更新方式',modes[d.settings.mode])}
 ${d.settings.mode==='off'?'':info('主机时间',scheduleText(d.settings.schedule))}
 ${info('Debian 网络',routeLabel(d.settings,'apt'))}
 ${d.settings.mode!=='off'?info('定时器',d.timer==='active'?'运行中':'未就绪'):''}
 <small>仅管理 Debian 系统、已安装的软件包和已选驱动。错过计划不会在开机时补装。需要重启时通知管理员。</small></div>`
}
function updates(d,r){
 const last=d.report,failed=['stopped','error'].includes(last.status)
 const patches=last.checked?(last.count?'有 '+last.count+' 个可用更新':'未发现待更新的软件包')+' · '+date(last.checked):'在操作系统更新中检查补丁'
 const status=r===undefined?'正在读取…':!r?'版本信息暂时不可用':r.problem?'上次检查失败':r.available?(r.latest===r.current?'发现新构建 '+r.latestBuild:'可更新至 v'+r.latest):r.latest?'未发现新版本':'尚未检查'
 return `<div class="card stack">${title('Debian 13',action('操作系统更新','tab','refresh','compact','data-tab="deb"'))}
 ${info('软件源',d.trustedSources?'受管 HTTPS 软件源':'请核对系统软件源')}
 ${info('更新状态',patches)}${info('需要重启',d.reboot?'是，保存工作后手动重启':'否')}
 ${info('操作系统更新',modes[d.settings.mode]+(d.settings.mode==='off'?'':' · '+scheduleText(d.settings.schedule)))}</div>
 <div class="card stack">${title('作死Nas · v'+(r?.current||state.me.version||'—'),action('作死Nas 更新','tab','info','compact','data-tab="release"'))}
 ${info('当前构建',state.me.build?.id||'本地构建')}${info('GitHub 正式版',status)}<small>只检查版本，安装由管理员决定。</small></div>
 <div class="card stack">${title('上次任务',action('任务记录','tab','log','compact','data-tab="maintenance"'))}
 ${last.status?`<div class="line wrap">${badge(stages[last.status]||last.status,failed?'red':'blue')}<span>${esc(jobLabel(last))}</span><small>${date(last.finished||last.started)}</small></div>
 <p class="selectable">${esc(last.message||last.current)}</p>`:'<small>还没有维护记录</small>'}</div>`
}

function maintenance(d,history){
 const r=d.report
 const previous=history?.filter(item=>item.id!==r.id).slice(0,8)||[]
 const end=r.finished?Date.parse(r.finished):serverNow()
 const elapsed=r.started?Math.max(0,Math.round((end-Date.parse(r.started))/1000)):0
 return `<div class="card stack">${title(isBusy(d)?'当前任务':'最近任务')}
 ${r.status?`<div class="line wrap"><strong>${esc(jobLabel(r))}</strong>
 <small>${date(r.started)} · 耗时 ${elapsed} 秒</small></div>
 <small class="selectable mono">${esc(r.id||'')}</small>${packageReport(d)}`:'<small>还没有维护记录</small>'}</div>
 <div class="card stack">${title('历史记录',action('打开日志中心','allMaintenance','log','compact'))}
 ${history===undefined?loading():!history?hint('维护记录暂时不可用，可在日志中心重试。','warning'):previous.length?previous.map(j=>`<div class="space-between wrap">
 <div class="stack-info grow"><b>${esc(jobLabel(j))}</b><small>${date(j.started)} · ${esc(stages[j.status]||j.status)}</small></div>
 ${action('详情','jobHistory','right','compact',`data-id="${esc(j.id)}"`)}</div>`).join(''):'<small>没有更早的记录</small>'}</div>`
}

function deb(d){
 const report=d.report,locked=(!d.trustedSources||isBusy(d)||d.trialId)?'disabled':''
 const pending=report.pending||[]
 return `<div class="card stack">
 ${title('Debian 13 · 安全与系统补丁',action('检查更新','check','refresh','compact',locked)+action('全部更新','upgrade','download','compact primary',locked))}
 ${d.reboot?hint('更新后需要重启。请保存工作并关闭虚拟机。','warning'):''}
 ${report.checked?info('上次检查',date(report.checked)):''}
 ${['package-plan','package-apply','driver'].includes(report.kind)&&!report.plan&&!isBusy(d)?'':packageReport(d)}
 ${report.count?`${changes(pending)}<div class="space-between wrap"><small>共 ${report.count} 项，最多显示 200 项</small>${pending.some(p=>p.from)?action('选择更新项','selectPackages','check','compact',locked):''}</div>`:''}
 <small>限定 Debian 13 官方源。系统会核对依赖，拒绝卸载其他软件包的计划。</small>
 </div>`
}
function access(){
 const me=state.me
 return `<div class="card stack">${title('网页管理入口',me.ports?action('端口与证书','ports','settings','compact'):'')}
 ${info('当前连接',location.origin)}${me.transport?info('加密连接',me.transport):''}
 ${hint(me.remote?'中继连接不能变更本地监听端口，请使用局域网地址登录。':'管理入口和文件共享使用独立的访问权限。')}
 </div><div class="card stack">${title('登录与授权')}
 <div class="toolbar wrap">${action('用户管理','policy','users','compact')}${!me.remote?action('登录防护','tab','shield','compact','data-tab="protection"')+action('远程访问','remote','network','compact'):''}</div></div>`
}
function strategyFields(cfg){
 const s=cfg.schedule
 return select('操作系统更新方式','mode',modes,cfg.mode)+
  field('开始时间（主机本地时间）','at',s.at,'time','required step="60"')+
  `<div class="line wrap">${Object.entries(weekdays).map(([k,v])=>check(v,'days',s.days.includes(k),k)).join('')}</div>`+
  hint('按此计划检查或安装 Debian 更新，可能重启部分服务。不会自动重启主机。')
}
async function packagePreview(d,which){
 const selectExisting=which==='selectPackages'
 const list=d.report.pending?.filter(p=>p.from&&/^[a-z0-9][a-z0-9.+-]{0,157}[a-z0-9+]$/.test(p.name))||[]
 const choose=selectExisting?`<div class="stack change-list">${list.map(p=>check(p.name+' · '+p.from+' → '+p.to,'package',false,p.name)).join('')}</div>`:
  field('Debian 包名（空格或逗号分隔）','names','','text','required maxlength="4096" placeholder="例如 rsync tree"')+
  hint('系统软件包可用 root 权限运行，请核对来源、用途与依赖。','warning')
 return dialog(selectExisting?'选择系统更新':'安装系统软件包',choose+
  hint('每次最多 32 个包。先刷新签名索引，确认预览后才会安装。'),{
  wide:true,ok:'生成预览',ready:form=>{
   if(selectExisting)pageRows($('.change-list',form),{label:'搜索待更新的软件包',size:12,search:item=>item.textContent})
  },submit:(x,fd)=>{
   const names=selectExisting?fd.getAll('package'):x.names.split(/[\s,，]+/).filter(Boolean)
   if(!names.length||names.length>32)throw Error('请选择 1 至 32 个包')
   return api('system',{action:'package-plan',selection:{names,upgrade:selectExisting}})
  }})
}
async function reviewPackage(p){
 if(!p||serverNow()>=Date.parse(p.until))throw Error('计划已过期，请重新预览')
 const removing=p.selection.remove
 return dialog(removing?'确认卸载':'确认软件包变更',info('所选软件包',p.selection.names.join(' · '))+changes(p.changes)+(p.installedBytes?info('展开总量（不扣除旧版）',bytes(p.installedBytes)):'')+
  hint(removing?'仅卸载列出的软件包。系统会复查依赖关系，保留配置文件。服务可能停止。':'将以系统权限安装所列包和依赖，可能启用或重启服务。安装前会重新核对计划。','warning')+
  check('我已核对所有变更','accept',false,'yes','required'),
  {wide:true,danger:removing,ok:removing?'确认卸载':'确认安装',submit:()=>api('system',{action:'package-apply',planId:p.id})})
}
function drivers(d){
 const selected=d.settings.drivers||[],locked=(!d.trustedSources||isBusy(d))?'disabled':''
 return `${title('内核、微码和硬件固件',action('随系统更新安装','follow','settings','compact'))}
 <div class="card stack">${title("最近的维护任务")}${packageReport(d)}</div>
 ${hint('硬件匹配来自 CPU 与 PCI 标识，仅供参考。新固件需明确选择，部分固件使用独立许可。已安装的软件包随系统补丁维护。')}
 <div class="card stack">${[...d.drivers].sort((x,y)=>Number(y.match)-Number(x.match)).map(d=>`<div class="line os-driver">
 <div class="grow stack-info"><strong>${esc(d.title)}</strong><small>${esc(d.id)} · ${esc(d.version||'尚未安装')}</small></div>
 <div class="toolbar">${d.match?badge('可能匹配','green'):''}${selected.includes(d.id)?badge('已选维护'):''}
 ${action(d.version?'更新':'安装','driver','','compact',`data-pkg="${esc(d.id)}" ${locked}`)}</div>
 </div>`).join('')}</div>`
}
function account(d){
 return `<div class="card stack">
 ${state.me.remote?hint('当前使用中继访问。外部 SSH 请使用 NAS 本机地址，不能使用中继域名。'):''}<div class="line">${tile('terminal',46)}<div class="stack-info grow"><strong>${esc(d.ssh)}</strong><small>绑定网页管理员 ${esc(state.me.user)}</small></div>${d.activated?pill('已激活'):badge('待激活','warm')}</div>
 ${state.me.remote?'':info('登录地址',`ssh ${d.ssh}@${location.hostname}`)}
 ${!demo()&&d.hostFingerprint?info('主机指纹 · Ed25519',d.hostFingerprint):''}
 ${info('root 远程登录',d.rootLocked?'已禁止':'未能确认禁止')}
 ${info('密码方式',state.me.separateSSH?'SSH 与 sudo 独立密码':'与网页共用')}
 ${info('用户公钥',d.publicKey?'已登记 Ed25519':'未登记')}
 <div class="toolbar wrap">
 ${d.activated?action('编辑公钥','public-key','key'):''}
 ${action(d.activated?'设置独立密码':'激活系统账户','activate','key','primary',d.rootLocked?'':'disabled')}
 ${action('打开 Web SSH','terminal','terminal','',d.activated?'':'disabled')}</div></div>
 ${!demo()?d.hostFingerprint?hint('首次使用外部 SSH 时，请逐字核对客户端提示的 Ed25519 主机指纹。算法不同或指纹不符时，先停止连接，再从可信控制台核实。'):hint('暂时无法读取 Ed25519 主机公钥，请在可信控制台核对 SSH 主机指纹。','warning'):''}
 ${hint('本机终端自动登录当前管理员。sudo 使用系统密码，默认与网页共用。可在个人设置改密时恢复共用。','warning')}
 <div class="card stack"><h2>其他管理员</h2><p>在用户管理中指定管理员。首次网页登录自动开通 SSH。降级或停用时撤销系统登录。管理员重置密码后，下次网页登录时重新开通。</p>
 ${action('用户管理','policy','users')}</div>`
}

import {aboutHeader} from './core.js'
export async function powerAction(act,owner=null){
  const {dialog,view}=prompts(owner)
  if(!['reboot','poweroff'].includes(act)||!state.me.managed)return
  const title=act==='reboot'?'重启系统':'关闭系统'
  const message='所有连接都会断开，请保存文件并关闭虚拟机。'+(act==='poweroff'?'再次开机可能需要现场按下电源键。':'重启后会在此页提示服务已恢复。')
  const ok=await dialog(title,hint(message,'warning'),{danger:true,ok:title,submit:()=>requestPower(act,act.toUpperCase())})
  if(!ok)return
  if(demo()){notice('演示已完成，未改变主机电源状态');return}
  if(act==='poweroff'){
   state.restarting=true
   view('正在关机',hint('主机已接受关机请求，开机后请重新打开本页登录。'))
  }
 }
 function about(){
  const b=state.me.build||{}
  return `<div class="card stack about-details">${aboutHeader()}
   <div class="space-between wrap">${info('系统名称',state.me.systemName)}${action('修改名称','renameDevice','edit','compact')}</div>
   ${info('操作系统主机名',state.overview?.hostname||'—')}
   ${info('构建时间（UTC）',b.at||'未标注')}
   ${info('源码修订',b.revision||'本地开发')}
   ${info('工具链与平台',[b.go,b.target].filter(Boolean).join(' · ')||'—')}
   ${b.source?`<details><summary>构建输入 SHA-256</summary><p class="selectable mono">${esc(b.source)}</p></details>`:''}</div>
   ${demo()?hint('演示会话使用临时文件和模拟主机。'):hint('请定期验证独立备份，并将管理端口限制在可信网络内。')}`
 }
 async function renameDevice(){
  const result=await dialog('修改系统名称',field('系统名称','name',state.me.systemName,'text','required maxlength="48"')+
   hint('支持 1 至 24 个中英文字符、数字、空格、点、下划线和短横线。新绑定的身份验证器将使用此名称。此操作保留操作系统主机名。'),
   {ok:'保存',submit:x=>api('device',{name:x.name.trim()})})
  if(!result)return
  state.me.systemName=result.name
  if(state.overview)state.overview.host=result.name
  document.title=result.name
  $('.device-label').textContent=result.name
  notice('已修改系统名称')
 }

export async function appliance(w,params={}){
 const {sections,parents}=navigation(),packages=packageList(w)
 let problem='',progressIssue=''
 let release,history,data,tab=state.me.managed?'overview':'about',seq=0,drawn=''
 const redraw=key=>()=>{if(!w.closed&&tab===key)draw()}
 const program=programUpdates(w,redraw('release'))
 const sharing=sharePane(w,redraw('shares'))
 const embedded={
  memory:memoryPane(w,redraw('memory')),
  addons:addonPane(w,redraw('addons')),
  shares:sharing,remote:relayPane(w,redraw('remote')),
  ups:powerPane(w,redraw('ups')),
  interfaces:controlPane(w,'interfaces',redraw('interfaces')),
  firewall:controlPane(w,'firewall',redraw('firewall'))
 }
 const network=()=>networkPage(data,tab)
 const panes={overview,power,patch:d=>updates(d,release),maintenance:d=>maintenance(d,history),deb,software:d=>software(d,packages),schedule,drivers,proxy:network,routes:network,dns:network,hosts:network,access,ssh:account,about,
  protection:()=>'<div class="guard-host">正在读取防护设置…</div>',release:()=>releaseCard(release,data)+program.html()}
 // Keep the navigation and independent Web settings available when the
 // system agent is busy or version information is unavailable.
 const source=key=>embedded[key]||['access','protection','about'].includes(key)?'':key==='release'?'release':'system'
 const panel=()=>{
  const path=source(tab)
  if(path&&!(path==='release'?release:data))return problem?
   '<div class="card stack">'+hint(problem,'warning')+'<div>'+action('重试','retry','refresh','compact')+'</div></div>':loading()
  const warning=path==='system'&&progressIssue?hint(progressIssue,'warning'):''
  return warning+(embedded[tab]?.html()??panes[tab](data))
 }
 const draw=()=>{
  if(w.closed)return
  const same=tab===drawn
  drawn=tab
  const scroll=same?$('.os-pane',w.body)?.scrollTop||0:0
  const side=$('aside',w.body),offset=[side?.scrollLeft||0,side?.scrollTop||0]
  const trace=same?$('.job-trace',w.body):null
  const focus=trace?.contains(document.activeElement)?document.activeElement.tagName:null
  const box=trace?.querySelector('pre'),auto=!box||box.scrollHeight-box.scrollTop-box.clientHeight<8
  const html=panel()
  w.html(`<div class="split preferences system-prefs">${menu(sections,parents[tab],tab)}${html}</div></div>`)
  const nav=$('aside',w.body)
  nav.scrollTo(...offset)
  if(!same){
   for(const b of [$('.nav .active',w.body),$('.os-tabs .active',w.body)])b?.scrollIntoView({block:'nearest',inline:'nearest'})
  }
  embedded[tab]?.bind?.()
  if(tab==='software'&&data)packages.bind((!data.trustedSources||isBusy(data)||data.trialId)?'disabled':'')
  if(tab==='protection')loginProtection($('.guard-host',w.body))
  const pane=$('.os-pane',w.body),next=$('.job-trace',w.body)
  if(next&&trace?.open){next.open=true;const log=next.querySelector('pre');if(log)log.scrollTop=auto?log.scrollHeight:box?.scrollTop||0}
  if(next&&focus)next.querySelector(focus)?.focus({preventScroll:true})
  if(next){
   const log=next.querySelector('pre')
   next.querySelector('summary').addEventListener('click',()=>{
    if(!next.open)requestAnimationFrame(()=>{
     if(!next.open||!next.isConnected)return
     log.scrollTop=log.scrollHeight
     next.scrollIntoView({block:'nearest'})
    })
   })
  }
  if(pane)pane.scrollTop=scroll
 }
 const load=async(protocol)=>{
  const now=++seq,route=source(tab)
  problem='';progressIssue=''
  if(!route){
   draw()
   await embedded[tab]?.load(protocol)
   return now===seq&&!w.closed
  }
  if(tab==='maintenance')history=undefined
  if(tab==='software')packages.set(undefined)
  if(drawn!==tab){
   if(route==='release')release=null
   else data=null
   draw()
  }
  let result
  try{result=await readStatus(route)}
  catch(e){
   if(now!==seq||w.closed)return false
   problem=(route==='release'?'暂时无法读取程序版本。':'暂时无法读取主机状态。')+e.message
  }
  if(now!==seq||w.closed)return false
  if(route==='release'){
   release=result
   if(result&&state.me.managed){
    const [extra]=await Promise.all([readStatus('system',8000).catch(()=>null),program.load()])
    if(now!==seq||w.closed)return false
    data=extra
   }
  }else data=result
  if(result&&tab==='software'&&!isBusy(result)){
   draw()
   const inv=await readStatus('system?view=packages',15000).catch(()=>null)
   if(now!==seq||w.closed)return false
   packages.set(inv)
  }
  if(result&&(tab==='patch'||tab==='maintenance')){
   const side=tab==='patch'?'release':'system?view=history'
   draw()
   const extra=await readStatus(side,8000).catch(()=>null)
   if(now!==seq||w.closed)return false
   if(tab==='patch')release=extra
   else history=extra||null
  }
  draw()
  return !!result
 }
 async function move(next){
  if(!Object.hasOwn(parents,next)||w.closed)return
  const cached=data&&source(tab)==='system'&&source(next)==='system'&&!['patch','maintenance','software'].includes(next)
  tab=next
  if(cached){seq++;draw();return}
  await load()
 }
 const apply=d=>{seq++;data=d;draw();notice(d.trialId?'请在 120 秒内确认网络设置':'系统设置已更新')}
 async function settings(which){
  const cfg=data.settings
  const body={
   strategy:()=>strategyFields(cfg),
   releaseSettings:()=>check('每天检查 GitHub 正式版','releases',cfg.schedule.releases)+field('主机本地时间','releaseAt',cfg.schedule.releaseAt||'04:30','time','required step="60"')+hint('若错过检查时间，开机后补查。仅检查版本信息。'),
   follow:()=>hint('仅在定时自动安装或手动安装更新时追加选中的包。取消选择不会卸载已安装的驱动。')+`<div class="os-options">${data.drivers.map(v=>check(v.title,'drivers',cfg.drivers?.includes(v.id),v.id)).join('')}</div>`
  }
  const result=await dialog(({strategy:'操作系统更新策略',releaseSettings:'作死Nas 更新管理',follow:'随系统更新安装'})[which],body[which](),{
   ok:'保存设置',submit:(x,all)=>{
    const next={...cfg}
    if(which==='strategy'){
     const days=all.getAll('days')
     if(!days.length)throw Error('请至少选择一天')
     next.mode=x.mode
     next.schedule={...cfg.schedule,days,at:x.at}
    }
    if(which==='releaseSettings')next.schedule={...cfg.schedule,releases:!!x.releases,releaseAt:x.releaseAt}
    if(which==='follow')next.drivers=all.getAll('drivers')
    return api('system',{action:'settings',settings:next})
   }
  })
  if(result)apply(result)
 }
 w.refresh=()=>load()
 w.navigate=async p=>{
  if(Object.hasOwn(parents,p.tab))tab=p.tab
  const ready=await load(p.protocol)
  if(ready&&!w.closed&&tab==='routes'&&p.preset==='docker'&&data)return w.act('network-route-docker')
 }
 w.act=async(act,b)=>{
  if(act==='reload')return load()
  if(act==='allMaintenance')return openApp('events',{tab:'maintenance'})
  if(act==='jobHistory')return openApp('events',{tab:'maintenance',job:b.dataset.id||data.report.id})
  if(act==='stopMaintenance'){
   const id=data.report.id,result=await stopMaintenance(id)
   if(result&&id===data.report.id){data.report=result.report;seq++;draw();notice('已发出停止请求')}
   return
  }
  if(act.startsWith('program-'))return program.act(act)
  if(act==='release'){
   b.disabled=true
   try{release=await api('release',{});seq++;draw();notice(release.problem||'已读取作死Nas 版本信息',!!release.problem)}
   finally{b.disabled=false}
   return
  }
  if(['newPackage','selectPackages','review','packageRemove','packageUpdate'].includes(act)){
   const selection=['packageRemove','packageUpdate'].includes(act)?{names:packages.names(b),remove:act==='packageRemove',upgrade:act==='packageUpdate'}:null
   const current=tab
   let d
   if(selection){
    b.disabled=true
    try{d=await api('system',{action:'package-plan',selection})}finally{b.disabled=false}
   }else d=act==='review'?await reviewPackage(data.report.plan):await packagePreview(data,act)
   if(d&&!w.closed){
    if(current===tab){
     data=d;seq++
     if(tab==='software'&&!isBusy(d))await load()
     else draw()
    }
    notice(act==='review'?'已提交变更任务':'已提交预览任务')
   }
   return
  }
  if(act==='tab')return move(b.dataset.tab)
  if(act==='installShare'||act==='installUPS')return installFeature(w,act==='installUPS'?'ups':b.dataset.service,()=>load())
  if(embedded[tab])return embedded[tab].act(act,b)
  if(act==='ports')return configurePort(w)
  if(act==='editProxy'||act.startsWith('network-')||act==='remote')return networkAction(act,data,apply,tab)
  if(['strategy','follow','releaseSettings'].includes(act))return settings(act)
  if(['policy','terminal'].includes(act))return openApp(act)
  if(act==='check'){data=await api('system',{action:'check'});seq++;draw();return}
  if(act==='reboot'||act==='poweroff')return powerAction(act,w)
  if(act==='renameDevice'){await renameDevice();draw();return}
  if(act==='public-key'){
   const d=await dialog('SSH 公钥',hint('清空后保存会撤销公钥。不会修改 SSH 密码。')+inputKey(data.publicKey||''),{ok:'保存',submit:x=>api('system',{action:'public-key',publicKey:x.publicKey})})
   if(d)apply(d)
   return
  }
  if(act==='activate'){
   const d=await dialog('系统登录凭据',
    hint('此处只修改 SSH 与 sudo 凭据。清空公钥将撤销原有公钥。','warning')+
    field('系统账户','name',data.ssh,'text','readonly')+
    field('独立系统密码','secret','','password','required minlength="8" maxlength="128" placeholder="至少 8 个字符"')+
    field('确认系统密码','again','','password','required')+inputKey(data.publicKey||''),{
     ok:'确认设置',submit:x=>{
      if(x.secret!==x.again)throw Error('两次系统密码不一致')
      return api('system',{action:'activate',systemPassword:x.secret,publicKey:x.publicKey})
     }
    })
   if(d){state.me=await api('session');apply(d)}
   return
  }
  if(act==='upgrade'||act==='driver'){
   const driver=b.dataset.pkg||'',confirm=driver?'INSTALL':'UPDATE'
   const d=await dialog(driver?'安装或更新 '+driver:'安装系统更新',hint('系统会刷新索引并安装可用的软件包。期间不要切断电源，部分服务可能重新启动。','warning')+
    check('我已核对维护内容','accept',false,'yes','required'),{ok:'确认安装',submit:()=>api('system',{action:act,driver,confirm})})
   if(d){data=d;seq++;draw();notice('已提交维护任务')}
  }
 }
 w.repeat(async()=>{
  if(w.layers.length||tab==='protection')return
  if(embedded[tab])return embedded[tab].tick?.()
  if(tab==='release')return release?.running?load():program.tick()
  if(source(tab)!=='system'||!data)return
  if(data.trialId&&data.trialUntil*1000<serverNow())return load()
  if(data.report.plan&&Date.parse(data.report.plan.until)<=serverNow()){
   data.report.plan=null
   draw()
  }
  if(!isBusy(data))return
  // Cached tabs share one live job. Changing tabs should not discard
  // a timeout or the result of that same request. A fresh report should.
  const current=data.report
  const applies=()=>!w.closed&&source(tab)==='system'&&data?.report===current
  let r
  try{r=await readStatus('system?view=progress',12000)}
  catch(e){
   if(applies()&&!progressIssue){
    progressIssue='进度更新中断，当前显示上次记录。正在重试。'+e.message
    draw()
   }
   return
  }
  if(!applies())return
  if(!['running','queued'].includes(r.status)){await load();return}
  const restored=!!progressIssue
  progressIssue=''
  if(restored||JSON.stringify(data.report)!==JSON.stringify(r)){
   data.report=r
   if(restored||['patch','deb','maintenance','software','drivers','power'].includes(tab))draw()
  }
 },3000)
 await w.navigate(params)
}
