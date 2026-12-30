import {$,$$,api,notice,esc,field,check,localDownload,icon,hint} from './core.js'

const entries={coast:'夏日海岸',dusk:'暮色海岸',plain:'柔和渐变',gradient:'自定渐变',custom:'本地壁纸'}
const palette=['#176ddd','#7854d6','#c9457e','#137d71','#bb5e24','#506686']
const base={format:'zslm-nas-theme',version:1,name:'夏日海岸',accent:palette[0],wallpaper:'coast',start:'#a3d8ff',end:'#a89cf4',opacity:93,radius:19,shortcuts:true,reduceMotion:false}
let saved=base,generation=0

// Derive legible foregrounds from the accent, including very light colors.
function brush(hex){
 const rgb=hex.slice(1).match(/../g).map(v=>parseInt(v,16))
 const shade=f=>'rgb('+rgb.map(n=>Math.round(n*f)).join(',')+')'
 const [r,g,b]=rgb.map(n=>n/255).map(n=>n<.04045?n/12.92:((n+.055)/1.055)**2.4)
 const lum=.2126*r+.7152*g+.0722*b
 const text=lum>=.215?'#08172c':lum>.18?'#000':'#fff'
 return {text,ink:shade(Math.min(1,Math.sqrt(.145/Math.max(.01,lum)))),rgb}
}
function apply(t){
 const root=document.documentElement,wall=$('#wall')
 const b=brush(t.accent)
 root.style.setProperty('--accent',t.accent)
 root.style.setProperty('--on-accent',b.text)
 root.style.setProperty('--blue',b.ink)
 root.style.setProperty('--blue2',b.ink)
 root.style.setProperty('--blue-bg','rgba('+b.rgb.join(',')+',.105)')
 root.style.setProperty('--radius',t.radius+'px')
 root.style.setProperty('--window','rgba(244,249,255,'+t.opacity/100+')')
 root.style.setProperty('--card','rgba(255,255,255,'+Math.min(1,t.opacity/100+.025)+')')
 document.body.classList.toggle('dusk',t.wallpaper==='dusk')
 document.body.classList.toggle('plain',t.wallpaper==='plain')
 document.body.classList.toggle('no-shortcuts',!t.shortcuts)
 document.body.classList.toggle('reduce-motion',t.reduceMotion)
 wall.style.removeProperty('background-image')
 if(t.wallpaper==='gradient')wall.style.backgroundImage='linear-gradient(140deg,'+t.start+','+t.end+')'
 if(t.wallpaper==='custom'&&t.image)wall.style.backgroundImage='url("data:image/jpeg;base64,'+t.image+'")'
}

export async function loadTheme(){
 const id=++generation
 try{
  const data=await api('theme',undefined,{signal:AbortSignal.timeout(5000)})
  if(id===generation){saved=data;apply(saved)}
 }catch(e){if(id===generation){apply(saved);notice('已使用默认外观。'+e.message,true)}}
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
export function themeEditor(root){
 ++generation
 let draft={...saved},preview=true,active=true
 const update=()=>{
  if(!active||!root.isConnected)return
  const swatches=$$('[data-wallpaper]',root)
  for(const button of swatches){
   const selected=button.dataset.wallpaper===draft.wallpaper
   button.classList.toggle('chosen',selected)
   button.setAttribute('aria-pressed',String(selected))
  }
  $('[data-gradient]',root).hidden=draft.wallpaper!=='gradient'
  $('[data-wallpaper=gradient] span',root).style.background='linear-gradient(140deg,'+draft.start+','+draft.end+')'
  if(draft.wallpaper==='custom')$('[data-wallpaper=custom] span',root).style.backgroundImage='url("data:image/jpeg;base64,'+draft.image+'")'
  for(const slider of $$('input[type=range]',root))slider.nextElementSibling.value=slider.value+slider.nextElementSibling.dataset.unit
  for(const dot of $$('[data-accent]',root))dot.classList.toggle('chosen',dot.dataset.accent===draft.accent)
  apply(preview?draft:saved)
 }
 function draw(){
  if(!active||!root.isConnected)return
  const t=draft
  root.innerHTML=`<form class="stack theme-form">
   <div class="space-between wrap"><div class="toolbar">${cmd('import','导入','upload')}${cmd('export','导出','download')}</div>
    <div class="toolbar">${check('实时预览','preview',preview)}<button type="submit" class="btn primary compact">保存主题</button></div></div>
   <input hidden type="file" data-file="import" accept=".json,application/json">
   <input hidden type="file" data-file="wallpaper" accept="image/jpeg,image/png">
   <div class="card stack">
    ${field('主题名称','name',t.name,'text','maxlength="32" required')}
    <h3>桌面壁纸</h3>
    <div class="theme-grid">${Object.entries(entries).map(([k,n])=>`<button type="button" class="swatch ${k}" data-wallpaper="${k}"><span>${k==='custom'?icon('upload',20):''}</span>${n}</button>`).join('')}</div>
    <div class="line wrap" data-gradient>${color('起点','start',t.start)}${color('终点','end',t.end)}</div>
    <small>本地壁纸支持 PNG 或 JPEG，最多 2 MiB。导出的主题包含所选壁纸。</small>
   </div>
   <div class="card stack">
    <h3>界面样式</h3>
    <div class="line wrap">${palette.map(c=>`<button type="button" class="theme-dot" data-accent="${c}" style="--dot:${c}" aria-label="主色 ${c}"></button>`).join('')}${color('自定主色','accent',t.accent)}</div>
    ${range('窗口不透明度','opacity',t.opacity,72,100,'%')}${range('窗口圆角','radius',t.radius,4,30,' px')}
    <div class="line wrap">${check('桌面快捷方式','shortcuts',t.shortcuts)}${check('减少动画','reduceMotion',t.reduceMotion)}</div>
   </div>
   <div class="space-between wrap">${cmd('reset','载入默认主题','restore')}${cmd('discard','放弃修改','close')}</div>
   <div class="form-error" role="alert"></div>
   ${hint('保存后，同一账户在其他浏览器登录也会使用该主题。切换页面将退出未保存的预览。')}
  </form>`
  const form=$('form',root)
  const report=e=>{const error=$('.form-error',root);if(error){error.textContent=e.message;error.scrollIntoView({block:'nearest'})}}
  form.oninput=ev=>{
   const el=ev.target,k=el.name
   if(!k)return
   if(k==='preview')preview=el.checked
   else if(k in base)draft[k]=el.type==='checkbox'?el.checked:el.type==='range'?+el.value:el.value
   update()
  }
  form.onclick=ev=>{
   const btn=ev.target.closest('button')
   if(!btn)return
   const {theme,wallpaper,accent}=btn.dataset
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
 draw()
 return ()=>{active=false;apply(saved)}
}
