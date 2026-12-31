import {$,$$,api,notice,esc,field,check,localDownload,icon,tile} from './core.js'

const entries={coast:'夏日海岸',dusk:'暮色海岸',plain:'柔和渐变',gradient:'自定渐变',custom:'本地壁纸'}
const modes={light:['sun','日间'],dark:['moon','夜间'],system:['vm','跟随系统']}
const icons={color:'缤纷',glass:'琉璃',line:'素描'}
const palette=['#176ddd','#7854d6','#c9457e','#137d71','#bb5e24','#506686']
const base={format:'zslm-nas-theme',version:2,name:'夏日海岸',mode:'system',icons:'color',taskbar:'',titlebar:'',accent:palette[0],wallpaper:'coast',start:'#a3d8ff',end:'#a89cf4',opacity:93,radius:19,shortcuts:true,reduceMotion:false}
const systemDark=matchMedia('(prefers-color-scheme: dark)')
let saved=base,displayed=base,loading
const rgb=hex=>hex.slice(1).match(/../g).map(v=>parseInt(v,16))
const lightness=color=>{
 const [r,g,b]=color.map(n=>n/255).map(n=>n<=.04045?n/12.92:((n+.055)/1.055)**2.4)
 return .2126*r+.7152*g+.0722*b
}
const contrast=(x,y)=>(Math.max(x,y)+.05)/(Math.min(x,y)+.05)
function foreground(hex){
 const l=lightness(rgb(hex))
 if(contrast(l,lightness([12,24,45]))>=4.5)return '#0c182d'
 return contrast(l,1)>=4.5?'#fff':'#000'
}
// Keep the selected fill intact. Adjust only the ink used for links,
// focus rings and active labels against their actual theme surfaces.
function ink(hex,dark){
 const original=rgb(hex),surface=lightness(dark?[42,56,78]:[236,243,253])
 const end=dark?255:0
 for(let step=0;step<=24;step++){
  const v=original.map(n=>Math.round(n+(end-n)*step/24))
  if(contrast(lightness(v),surface)>=4.8)return 'rgb('+v.join(',')+')'
 }
}
function apply(t){
 displayed=t
 const root=document.documentElement,wall=$('#wall')
 const dark=t.mode==='dark'||t.mode==='system'&&systemDark.matches
 const paint=(key,value)=>value?root.style.setProperty('--'+key,value):root.style.removeProperty('--'+key)
 root.dataset.scheme=dark?'dark':'light'
 root.dataset.icons=t.icons
 for(const name of ['taskbar','titlebar']){
  paint(name+'-bg',t[name])
  paint(name+'-fg',t[name]&&foreground(t[name]))
 }
 $('meta[name=theme-color]').content=t.taskbar||(dark?'#151f33':'#f2fbff')
 paint('accent',t.accent)
 paint('on-accent',foreground(t.accent))
 paint('blue',ink(t.accent,dark))
 paint('blue2','var(--blue)')
 paint('blue-bg','color-mix(in srgb,var(--blue) '+(dark?'16':'10')+'%,transparent)')
 paint('radius',t.radius+'px')
 paint('window','rgba('+(dark?'18,27,45':'244,249,255')+','+t.opacity/100+')')
 paint('card','rgba('+(dark?'31,43,64':'255,255,255')+','+Math.min(1,t.opacity/100+.025)+')')
 document.body.classList.toggle('dusk',t.wallpaper==='dusk')
 document.body.classList.toggle('plain',t.wallpaper==='plain')
 document.body.classList.toggle('no-shortcuts',!t.shortcuts)
 document.body.classList.toggle('reduce-motion',t.reduceMotion)
 const bg=t.wallpaper==='gradient'?'linear-gradient(140deg,'+t.start+','+t.end+')':
          t.wallpaper==='custom'&&t.image?'url("data:image/jpeg;base64,'+t.image+'")':''
 if(wall.style.backgroundImage!==bg)wall.style.backgroundImage=bg
}
systemDark.addEventListener('change',()=>{if(displayed.mode==='system')apply(displayed)})
apply(base)
export function loadTheme(){
 loading=api('theme',undefined,{signal:AbortSignal.timeout(5000)}).then(data=>{saved=data;apply(saved)})
  .catch(e=>{apply(saved);notice('已使用默认外观。'+e.message,true)})
 return loading
}

const color=(label,name,value)=>`<label class="theme-color"><span>${label}</span><input type="color" name="${name}" value="${esc(value)}"></label>`
const range=(label,name,value,min,max,unit)=>`<label class="theme-slider"><span>${label}</span><input type="range" name="${name}" value="${value}" min="${min}" max="${max}"><output data-unit="${unit}">${value}${unit}</output></label>`
const cmd=(name,label,ico)=>`<button class="btn compact" type="button" data-theme="${name}">${icon(ico,16)}${label}</button>`
function encode(file){
 return new Promise((resolve,reject)=>{
  const reader=new FileReader()
  reader.onerror=()=>reject(Error('无法读取壁纸'))
  reader.onload=()=>resolve(reader.result.split(',')[1])
  reader.readAsDataURL(file)
 })
}
const barColors={taskbar:'任务栏',titlebar:'窗口标题栏'}
const barColor=(key,t)=>`<div class="bar-color">
 ${color(barColors[key],key,t[key]||defaultBar(key))}
 <button type="button" class="text" data-auto-bar="${key}">自动</button></div>`
function defaultBar(key){
 const dark=document.documentElement.dataset.scheme==='dark'
 return key==='taskbar'?(dark?'#151f33':'#edf7ff'):(dark?'#202e47':'#f8fbff')
}

export function themeEditor(root){
 let draft,preview=true,active=true,page='palette'
 const update=()=>{
  if(!active||!root.isConnected)return
  for(const [key,value] of Object.entries({wallpaper:draft.wallpaper,mode:draft.mode,icons:draft.icons,accent:draft.accent,pane:page})){
   for(const button of $$('[data-'+key+']',root)){
    const selected=button.dataset[key]===value
    button.classList.toggle(key==='pane'?'active':'chosen',selected)
    button.setAttribute('aria-pressed',String(selected))
   }
  }
  for(const section of $$('[data-panel]',root))section.hidden=section.dataset.panel!==page
  $('[data-gradient]',root).hidden=draft.wallpaper!=='gradient'
  $('[data-wallpaper=gradient] span',root).style.background='linear-gradient(140deg,'+draft.start+','+draft.end+')'
  if(draft.wallpaper==='custom')$('[data-wallpaper=custom] span',root).style.backgroundImage='url("data:image/jpeg;base64,'+draft.image+'")'
  for(const slider of $$('input[type=range]',root))slider.nextElementSibling.value=slider.value+slider.nextElementSibling.dataset.unit
  apply(preview?draft:saved)
  for(const key of Object.keys(barColors)){
   const button=$('[data-auto-bar='+key+']',root)
   button.disabled=!draft[key]
   button.textContent=draft[key]?'恢复自动':'自动'
   if(!draft[key])$('[name='+key+']',root).value=defaultBar(key)
  }
 }
 function draw(){
  if(!active||!root.isConnected)return
  const t=draft
  root.innerHTML=`<form class="stack theme-form">
   <div class="space-between wrap">
    <div class="tabs"><button type="button" data-pane="palette">配色与图标</button><button type="button" data-pane="wall">壁纸与窗口</button></div>
    <div class="toolbar">${check('实时预览','preview',preview)}<button type="submit" class="btn primary compact" title="保存到当前账户，下次登录自动应用">保存主题</button></div>
   </div>
   <input hidden type="file" data-file="import" accept=".json,application/json">
   <input hidden type="file" data-file="wallpaper" accept="image/jpeg,image/png">
   <section class="card stack" data-panel="palette">
    <h3>外观模式</h3>
    <div class="theme-choices">${Object.entries(modes).map(([key,[i,title]])=>`<button type="button" data-mode="${key}">${icon(i,17)}${title}</button>`).join('')}</div>
    <div class="theme-accent line wrap"><h3>主色</h3>${palette.map(c=>`<button type="button" class="theme-dot" data-accent="${c}" style="--dot:${c}" aria-label="主色 ${c}"></button>`).join('')}${color('自定主色','accent',t.accent)}</div>
    <div class="theme-bars">${Object.keys(barColors).map(key=>barColor(key,t)).join('')}</div>
    <h3>图标主题</h3>
    <div class="theme-choices">${Object.entries(icons).map(([key,title])=>`<button type="button" data-icons="${key}"><span>${tile('files',32)}${tile('storage',32)}${tile('terminal',32)}</span>${title}</button>`).join('')}</div>
   </section>
   <section class="card stack" data-panel="wall">
    <h3>桌面壁纸</h3>
    <div class="theme-grid">${Object.entries(entries).map(([k,n])=>`<button type="button" class="swatch ${k}" data-wallpaper="${k}"><span>${k==='custom'?icon('upload',20):''}</span>${n}</button>`).join('')}</div>
    <div class="line wrap" data-gradient>${color('起点','start',t.start)}${color('终点','end',t.end)}</div>
    <small>本地壁纸支持 PNG 或 JPEG，最多 2 MiB。导出的主题包含所选壁纸。</small>
    ${range('窗口不透明度','opacity',t.opacity,72,100,'%')}${range('窗口圆角','radius',t.radius,4,30,' px')}
    <div class="line wrap">${check('显示桌面快捷方式','shortcuts',t.shortcuts)}${check('减少动画','reduceMotion',t.reduceMotion)}</div>
   </section>
   <div class="theme-actions">
    ${field('主题名称','name',t.name,'text','maxlength="32" required')}
    <div class="toolbar">${cmd('import','导入','upload')}${cmd('export','导出','download')}</div>
   </div>
   <div class="space-between wrap">${cmd('reset','载入默认主题','restore')}${cmd('discard','放弃修改','close')}</div>
   <div class="form-error" role="alert"></div>
  </form>`
  const form=$('form',root)
  const report=e=>{const error=$('.form-error',root);if(error){error.textContent=e.message;error.scrollIntoView({block:'nearest'})}}
  form.oninput=ev=>{
   const el=ev.target,k=el.name
   if(!k)return
   if(k==='preview')preview=el.checked
   else if(Object.hasOwn(base,k))draft[k]=el.type==='checkbox'?el.checked:el.type==='range'?+el.value:el.value
   update()
  }
  form.onclick=ev=>{
   const btn=ev.target.closest('button')
   if(!btn)return
   const {theme,wallpaper,accent,mode,icons,autoBar,pane}=btn.dataset
   if(mode)draft.mode=mode
   if(icons)draft.icons=icons
   if(autoBar&&Object.hasOwn(barColors,autoBar))draft[autoBar]=''
   if(pane)page=pane
   if(theme==='import'||wallpaper==='custom')return $('[data-file='+(theme||'wallpaper')+']',form).click()
   if(theme==='export'){
    if(!form.reportValidity())return
    localDownload('zslm-theme.json',JSON.stringify(draft,null,2)+'\n');return
   }
   if(theme==='reset'||theme==='discard'){draft={...(theme==='reset'?base:saved)};preview=true;draw();return}
   if(accent){draft.accent=accent;form.elements.accent.value=accent}
   if(wallpaper){
    if(draft.name===entries[draft.wallpaper]){draft.name=entries[wallpaper];form.elements.namedItem('name').value=draft.name}
    draft.wallpaper=wallpaper;delete draft.image
    $('[data-wallpaper=custom] span',root).style.removeProperty('background-image')
   }
   update()
  }
  for(const input of $$('[data-file]',form))input.onchange=async()=>{
   const file=input.files?.[0]
   if(!file)return
   const importing=input.dataset.file==='import'
   input.value=''
   if(file.size>(importing?3:2)*1024*1024){report(Error('文件超过导入大小限制'));return}
   try{
    let candidate
    if(importing){
     try{candidate=JSON.parse(await file.text())}catch{throw Error('不是有效的主题 JSON 文件')}
    }else candidate={...draft,wallpaper:'custom',image:await encode(file)}
    const clean=await api('theme/preview',candidate)
    if(!form.isConnected)return
    draft=clean;preview=true;draw();notice('已载入预览，保存后生效')
   }catch(e){report(e)}
  }
  form.onsubmit=async ev=>{
   ev.preventDefault()
   const b=$('[type=submit]',form);b.disabled=true
   try{
    saved=await api('theme',draft,{method:'PUT'})
    draft={...saved};apply(saved);draw();notice('主题已保存')
   }catch(e){b.disabled=false;report(e)}
  }
  update()
 }
 root.innerHTML='<div class="spin"></div>'
 Promise.resolve(loading).then(()=>{draft={...saved};draw()})
 return ()=>{active=false;apply(saved)}
}
