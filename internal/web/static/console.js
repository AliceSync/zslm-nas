import {$,state,demo,api,esc,icon,action,tool,field,hint,attempt,notice,openApp} from './core.js'

import {RFBKeyboard,packet,typeKeys,guestPoint} from './rfb-input.js'

const utf8=new TextEncoder()
function streamSession(id){
 const ctl=new AbortController()
 let stopped=false,queue=Promise.resolve(),bytes=0
 const stop=()=>{
  if(stopped)return
  stopped=true
  ctl.abort()
  api('disconnect?id='+id,{},{keepalive:true}).catch(()=>{})
 }
 const post=(b,suffix='')=>{
  if(stopped)return Promise.resolve()
  if(bytes>256*1024){stop();return Promise.reject(Error('控制台输入过快'))}
  bytes+=b.length
  const p=queue.then(()=>api('input?id='+id+suffix,b,{raw:true,signal:ctl.signal}))
  queue=p.catch(()=>{}).finally(()=>bytes-=b.length)
  return p
 }
 return {
  stop,
  async stream(){return (await api('stream?id='+id,undefined,{response:true,signal:ctl.signal})).body.getReader()},
  send:post,
  resize:(c,r)=>post(new Uint8Array(),'&size='+c+'x'+r),
  get stopped(){return stopped}
 }
}

const palette=['#1e293b','#fa7488','#83e5b5','#f6db7b','#79aaff','#e1a4ff','#55dcfa','#c9d8ec','#8092ae','#ff969b','#acfcba','#fff497','#9abaff','#e0acfb','#89faff','#ffffff']
const wide=ch=>/[\u1100-\u115F\u2E80-\uA4CF\uAC00-\uD7A3\uF900-\uFAFF\uFE10-\uFE6F\uFF01-\uFF60\uFFE0-\uFFE6]|\p{Extended_Pictographic}/u.test(ch)
const limit=(n,max)=>Math.max(0,Math.min(n,max))
// A small VT-style terminal for shell work. Ignore OSC, DCS, control strings
// and unknown modes. Terminal output is never inserted as markup.
export class Screen{
 constructor(el,send){
  this.el=el;this.send=send;this.x=0;this.y=0;this.cols=80;this.rows=24
  this.screen=Array.from({length:this.rows},()=>[]);this.scroll=[];this.saved=[0,0]
  this.mode='normal';this.data='';this.fg='';this.bg='';this.bold=false
  this.top=0;this.bottom=this.rows-1;this.autowrap=true;this.show=true;this.reverse=false
 }
 resize(cols,rows){
  this.cols=cols
  while(this.screen.length<rows)this.screen.push([])
  while(this.screen.length>rows){
   if(this.y>=rows){this.push(this.screen.shift());this.y--}
   else this.screen.pop()
  }
  this.rows=rows;this.x=limit(this.x,cols-1);this.y=limit(this.y,rows-1)
  this.top=0;this.bottom=rows-1
  this.paint()
 }
 push(row){
  if(this.alt)return
  this.scroll.push(row)
  if(this.scroll.length>700)this.scroll.shift()
 }
 line(){
  if(this.y===this.bottom){
   const row=this.screen.splice(this.top,1)[0];if(this.top===0)this.push(row)
   this.screen.splice(this.bottom,0,[])
  }else this.y=Math.min(this.rows-1,this.y+1)
 }
 put(ch){
  const len=wide(ch)?2:1
  if(this.x+len>this.cols){
   if(this.autowrap){this.x=0;this.line()}else this.x=this.cols-len
  }
  const row=this.screen[this.y]
  let fg=this.fg,bg=this.bg
  if(this.reverse){fg=this.bg||'#142338';bg=this.fg||'#e1efff'}
  row[this.x++]={ch,fg,bg,bold:this.bold}
  if(len===2)row[this.x++]={ch:''}
 }
 feed(text){
  for(const ch of text){
   switch(this.mode){
   case 'string':
    if(ch==='\x07')this.mode='normal'
    if(ch==='\x1b')this.mode='endString'
    continue
   case 'endString':this.mode=ch==='\\'?'normal':'string';continue
   case 'skip':this.mode='normal';continue
   case 'escape':
    this.mode='normal'
    if(ch==='['){this.mode='csi';this.data=''}
    else if(']P^_X'.includes(ch))this.mode='string'
    else if('()*+#%'.includes(ch))this.mode='skip'
    else if(ch==='7')this.saved=[this.x,this.y]
    else if(ch==='8')[this.x,this.y]=this.saved
    else if(ch==='D')this.line()
    else if(ch==='M'){
     if(this.y===this.top){this.screen.splice(this.bottom,1);this.screen.splice(this.top,0,[])}
     else this.y=Math.max(0,this.y-1)
    }
    this.y=limit(this.y,this.rows-1)
    continue
   case 'csi':
    if(ch>='@'&&ch<='~'){this.csi(ch,this.data);this.mode='normal'}
    else if(this.data.length<100)this.data+=ch
    else this.mode='normal'
    continue
   }
   if(ch==='\x1b'){this.mode='escape';continue}
   if(ch==='\r')this.x=0
   else if(ch==='\n'||ch==='\v'||ch==='\f')this.line()
   else if(ch==='\b')this.x=Math.max(0,this.x-1)
   else if(ch==='\t')this.x=Math.min(this.cols-1,(Math.floor(this.x/8)+1)*8)
   else if(ch>=' '&&ch!=='\x7f')this.put(ch)
  }
  this.paint()
 }
 csi(cmd,raw){
  const nums=raw.replace(/^[?>]/,'').split(';').map(n=>limit(parseInt(n,10)||0,9999))
  const [a,b]=nums,n=a||1,row=this.screen[this.y]
  switch(cmd){
   case 'H':case 'f':this.y=n-1;this.x=(b||1)-1;break
   case 'd':this.y=n-1;break
   case 'A':this.y-=n;break
   case 'B':this.y+=n;break
   case 'C':this.x+=n;break
   case 'D':this.x-=n;break
   case 'E':this.y+=n;this.x=0;break
   case 'F':this.y-=n;this.x=0;break
   case 'G':case '\x60':this.x=n-1;break
   case 'r':if(n<(b||this.rows)&&(b||this.rows)<=this.rows){this.top=n-1;this.bottom=(b||this.rows)-1;this.x=this.y=0}break
   case 'J':
    if(a===2||a===3){this.screen=Array.from({length:this.rows},()=>[]);if(a===3)this.scroll=[]}
    else if(a===0){row.splice(this.x);for(let i=this.y+1;i<this.rows;i++)this.screen[i]=[]}
    else if(a===1){row.fill(null,0,this.x+1);for(let i=0;i<this.y;i++)this.screen[i]=[]}
    break
   case 'K':if(a===0)row.splice(this.x);else if(a===1)row.fill(null,0,this.x+1);else if(a===2)this.screen[this.y]=[];break
   case 's':this.saved=[this.x,this.y];break
   case 'u':[this.x,this.y]=this.saved;break
   case 'P':row.splice(this.x,n);break
   case 'X':row.fill(null,this.x,this.x+n);break
   case '@':row.splice(this.x,0,...Array(Math.min(n,this.cols)).fill(null));row.length=Math.min(row.length,this.cols);break
   case 'L':case 'M':
    if(this.y>=this.top&&this.y<=this.bottom){
     for(let i=0;i<Math.min(n,this.rows);i++){
      this.screen.splice(cmd==='L'?this.bottom:this.y,1);this.screen.splice(cmd==='L'?this.y:this.bottom,0,[])
     }
    }
    break
   case 'h':case 'l':
    if(!raw.startsWith('?'))break
    for(const mode of nums){
     const set=cmd==='h'
     if(mode===25)this.show=set
     if(mode===7)this.autowrap=set
     if(mode===1)this.appKeys=set
     if(mode===2004)this.bracket=set
     if([47,1049,1047].includes(mode)){
      if(set&&!this.alt){
       this.alt=[this.screen,this.x,this.y]
       this.screen=Array.from({length:this.rows},()=>[]);this.x=this.y=0
      }else if(!set&&this.alt){
       [this.screen,this.x,this.y]=this.alt;this.alt=null;this.resize(this.cols,this.rows)
      }
     }
    }
    break
   case 'n':if(a===6)this.send(`\x1b[${this.y+1};${this.x+1}R`);break
   case 'm':this.color(nums);break
  }
  this.y=limit(this.y,this.rows-1);this.x=limit(this.x,this.cols-1)
 }
 color(args){
  for(let i=0;i<args.length;i++){
   const n=args[i]
   if(n===0){this.fg='';this.bg='';this.bold=false;this.reverse=false}
   else if(n===1||n===22)this.bold=n===1
   else if(n===7||n===27)this.reverse=n===7
   else if(n===39)this.fg=''
   else if(n===49)this.bg=''
   else if(n>=30&&n<38)this.fg=palette[n-30]
   else if(n>=40&&n<48)this.bg=palette[n-40]
   else if(n>=90&&n<98)this.fg=palette[n-82]
   else if(n>=100&&n<108)this.bg=palette[n-92]
   else if(n===38||n===48){
    let color='',m=args[++i]
    if(m===5){
     const v=limit(args[++i]||0,255),table=[0,95,135,175,215,255]
     color=v<16?palette[v]:v<232?'rgb('+[Math.floor((v-16)/36),Math.floor((v-16)/6)%6,(v-16)%6].map(x=>table[x]).join(',')+')':'rgb('+[1,2,3].map(()=>8+10*(v-232)).join(',')+')'
    }else if(m===2&&args.length>=i+4){color='rgb('+args.slice(i+1,i+4).map(x=>limit(x,255)).join(',')+')';i+=3}
    this[n===38?'fg':'bg']=color
   }
  }
 }
 paint(){
  if(this.painting)return
  this.painting=true
  requestAnimationFrame(()=>{
   this.painting=false
   const el=this.el
   if(!el.isConnected)return
   const bottom=el.scrollHeight-el.scrollTop-el.clientHeight<45
   const frag=document.createDocumentFragment()
   const lines=this.alt?[]:this.scroll
   const start=lines.length
   for(const [i,row] of [...lines,...this.screen].entries()){
    const cursor=this.show&&i===start+this.y?Math.min(this.cols-1,this.x):-1
    const line=document.createElement('div')
    let last=null,span=null,text=''
    for(let j=0;j<Math.min(this.cols,Math.max(row.length,cursor+1));j++){
     const cell=row[j]||{},key=[cell.fg,cell.bg,cell.bold,cursor===j].join('|')
     if(key!==last){
      if(span)span.textContent=text
      span=document.createElement('span');text='';last=key
      if(cell.fg)span.style.color=cell.fg
      if(cell.bg)span.style.background=cell.bg
      if(cell.bold)span.style.fontWeight='bold'
      if(j===cursor)span.className='cursor'
      line.append(span)
     }
     text+=cell.ch??' '
    }
    if(span)span.textContent=text
    frag.append(line)
   }
   el.replaceChildren(frag)
   if(bottom||this.alt)el.scrollTop=el.scrollHeight
  })
 }
}

const termKeys={Enter:'\r',Escape:'\x1b',Backspace:'\x7f',Delete:'\x1b[3~',Tab:'\t',Insert:'\x1b[2~',Home:'\x1b[H',End:'\x1b[F',PageUp:'\x1b[5~',PageDown:'\x1b[6~',F1:'\x1bOP',F2:'\x1bOQ',F3:'\x1bOR',F4:'\x1bOS',F5:'\x1b[15~',F6:'\x1b[17~',F7:'\x1b[18~',F8:'\x1b[19~',F9:'\x1b[20~',F10:'\x1b[21~',F11:'\x1b[23~',F12:'\x1b[24~'}
const arrows={ArrowUp:'A',ArrowDown:'B',ArrowRight:'C',ArrowLeft:'D'}
// One window owns the tab strip. Each terminal owns its stream, input
// queue, emulator and resize observer. Switching tabs preserves the PTY.
export function terminal(w){
 const tabs=new Map()
 let next=1,current
 w.html(`<div class="ssh-shell"><div class="ssh-strip">
   <div class="ssh-tabs" role="tablist" aria-label="SSH 会话"></div>
   ${tool('plus','新建 SSH 标签','newTab')}</div>
   <div class="ssh-panes"></div></div>`)
 const strip=$('.ssh-tabs',w.body),panes=$('.ssh-panes',w.body)
 function show(tab,keyboard=false){
  if(!tab||w.closed)return
  for(const item of tabs.values()){
   const selected=item===tab
   item.panel.hidden=!selected
   item.label.tabIndex=selected?0:-1
   item.label.setAttribute('aria-selected',String(selected))
   item.root.classList.toggle('selected',selected)
  }
  current=tab
  tab.root.scrollIntoView({block:'nearest',inline:'nearest'})
  if(keyboard)tab.label.focus({preventScroll:true})
  else tab.term.focus()
 }
 function create(){
  if(tabs.size>=12){notice('已打开 12 个终端标签，请先关闭不需要的标签');return}
  const id=String(next++),title=(demo()?'guest':state.me.ssh||state.me.user)+' · '+id
  const root=document.createElement('div'),panel=document.createElement('div')
  root.className='ssh-tab'
  root.dataset.sshTab=id
  root.innerHTML=`<button role="tab" id="ssh-tab-${id}" aria-controls="ssh-panel-${id}" data-act="showSSH">
   <i aria-hidden="true"></i><span>${esc(title)}</span></button>${tool('close','关闭标签 '+id,'closeSSH')}`
  const label=$('[role=tab]',root)
  panel.className='ssh-pane'
  panel.dataset.sshPane=id
  panel.id='ssh-panel-'+id
  panel.setAttribute('role','tabpanel')
  panel.setAttribute('aria-labelledby',label.id)
  strip.append(root);panes.append(panel)
  const term=terminalTab(w,panel,status=>{
   root.dataset.status=status
   label.title=title+' · '+status
   label.setAttribute('aria-label',label.title)
  })
  const tab={root,panel,label,term,id}
  tabs.set(id,tab)
  show(tab)
 }
 function remove(tab,keyboard=false){
  if(!tab)return
  const order=Array.from(tabs.values()),index=order.indexOf(tab)
  tab.term.dispose()
  tabs.delete(tab.id)
  tab.root.remove();tab.panel.remove()
  if(!tabs.size){w.close();return}
  if(current===tab)show(order[index+1]||order[index-1],keyboard)
  else current.term.focus()
 }
 strip.onkeydown=e=>{
  if(e.target.getAttribute('role')!=='tab')return
  const order=Array.from(tabs.values()),i=order.indexOf(current)
  const index={ArrowLeft:(i+order.length-1)%order.length,ArrowRight:(i+1)%order.length,Home:0,End:order.length-1}[e.key]
  if(e.key==='Delete'){e.preventDefault();remove(current,true)}
  else if(Number.isInteger(index)){e.preventDefault();show(order[index],true)}
 }
 w.act=(act,b)=>{
  const tab=tabs.get(b.closest('[data-ssh-tab]')?.dataset.sshTab)
  if(act==='newTab')create()
  else if(act==='showSSH')show(tab)
  else if(act==='closeSSH')remove(tab)
  else if(current?.panel.contains(b))return current.term.act(act)
 }
 w.navigate=params=>{if(params.newTab)create()}
 w.refresh=()=>current?.term.refresh()
 w.focus=()=>current?.term.focus()
 w.clean.push(()=>{for(const tab of tabs.values())tab.term.dispose();tabs.clear()})
 create()
}

function terminalTab(w,body,report){
 let link=null,observer,screen,connecting=false,closed=false
 function html(s){if(!closed)body.innerHTML=s}
 function focus(){
  if(!closed&&!body.hidden&&state.top===w&&!w.el.hidden)
   $('.term-input:not(:disabled),[data-act=connect]',body)?.focus({preventScroll:true})
 }
 function stop(){
  link?.stop();link=null;observer?.disconnect()
  if(screen)screen.send=()=>{}
 }
 function initial(){
  stop();report('未连接')
  html(`<div class="term-start"><div>${icon('terminal',42)}
   <h2>${demo()?'离线演示终端':'连接本机 SSH'}</h2>
   <p>${demo()?'这里提供几个固定的演示命令。不会启动 Shell 或连接真实主机。':'以当前管理员的系统身份登录，执行 sudo 时请使用系统密码。'}</p>
   ${action(demo()?'打开终端':'连接 SSH','connect','terminal','primary')}</div></div>`)
 }
 async function start(){
  if(link||connecting||closed)return
  connecting=true;report('连接中')
  try{await connect();if(!closed&&!link&&!screen)initial()}
  catch(e){if(!closed){initial();notice(e.message,true)}}
  finally{connecting=false}
 }
 async function connect(){
  if(!demo()){
   if(!state.me.managed)throw Error('请使用专用系统安装脚本启用管理员身份绑定')
   const identity=await api('system?view=identity')
   if(closed)return
   if(!identity.activated){notice('请先激活自己的系统登录账户');openApp('system',{tab:'ssh'});return}
  }
  if(closed)return
  const conn=await api('console',{kind:'ssh',name:state.me.ssh||'',cols:88,rows:24})
  const session=streamSession(conn.id)
  if(closed){session.stop();return}
  link=session;report('已连接')
  const send=text=>attempt(()=>session.send(utf8.encode(text)))
  html(`<div class="terminal-body">
   <div class="term-bar"><span class="live">${demo()?'演示 · guest@zslm':'SSH · 127.0.0.1'}</span><span class="spread"></span>
   ${action('Ctrl+C','interrupt','','compact')+action('Tab','tab','','compact')+action('Esc','esc','','compact')+action('断开','disconnect','','compact')}</div>
   <div class="terminal" role="log" aria-label="终端输出"></div>
   <textarea class="term-input" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="终端输入"></textarea>
   <span class="char-test">MMMMMMMMMM</span>
   </div>`)
  const term=$('.terminal',body),input=$('.term-input',body),metrics=$('.char-test',body)
  const vt=new Screen(term,send);screen=vt
  term.addEventListener('click',()=>{if(!getSelection()?.toString())input.focus({preventScroll:true})})
  const size=()=>{
   if(!term.clientWidth||session.stopped)return
   const width=metrics.getBoundingClientRect().width/10||8
   const c=Math.max(20,Math.min(320,Math.floor((term.clientWidth-34)/width)))
   const r=Math.max(5,Math.min(140,Math.floor((term.clientHeight-24)/20)))
   if(c!==vt.cols||r!==vt.rows){vt.resize(c,r);attempt(()=>session.resize(c,r))}
  }
  observer=new ResizeObserver(size);observer.observe(term)
  input.onkeydown=e=>{
   if(e.isComposing||e.metaKey||e.ctrlKey&&e.shiftKey&&['V','C'].includes(e.key))return
   let text=termKeys[e.key]
   if(arrows[e.key])text=(vt.appKeys?'\x1bO':'\x1b[')+arrows[e.key]
   if(e.ctrlKey&&e.key.length===1){
    const code=e.key.toUpperCase().charCodeAt(0)
    if(code>=64&&code<=95)text=String.fromCharCode(code-64)
   }else if(e.altKey&&e.key.length===1)text='\x1b'+e.key
   if(typeof text==='string'){e.preventDefault();send(text)}
  }
  input.onpaste=e=>{
   e.preventDefault()
   const s=e.clipboardData.getData('text/plain')
   if(utf8.encode(s).length>32768){notice('粘贴内容超过 32 KiB',true);return}
   if(/[\r\n\x00-\x08\x0b-\x1f]/.test(s)){notice('请逐行粘贴，不接受带控制字符的输入',true);return}
   send(vt.bracket?'\x1b[200~'+s+'\x1b[201~':s)
  }
  input.oninput=e=>{if(!e.isComposing&&input.value){send(input.value);input.value=''}}
  focus();size()
  try{
   const reader=await session.stream(),decoder=new TextDecoder()
   while(!session.stopped){
    const {done,value}=await reader.read()
    if(done)break
    vt.feed(decoder.decode(value,{stream:true}))
   }
  }catch(e){if(!session.stopped)notice(e.message,true)}
  finally{
   if(session===link){
    stop()
    if(!closed){
     report('已断开')
     const bar=$('.term-bar',body)
     bar.innerHTML=`<span>连接已关闭</span><span class="spread"></span>${action('重新连接','connect','play','compact')}`
     input.disabled=true
     vt.show=false;vt.paint()
    }
   }
  }
 }
 function act(name){
  if(name==='connect')return start()
  if(name==='disconnect'){initial();return}
  if(link){
   if(name==='interrupt')screen.send('\x03')
   if(name==='tab')screen.send('\t')
   if(name==='esc')screen.send('\x1b')
   $('.term-input',body)?.focus()
  }
 }
 html('<div class="term-start">正在连接终端…</div>')
 start()
 return {act,focus,refresh(){if(!connecting&&!link)start();else focus()},dispose(){closed=true;stop()}}
}

// RFB 3.8, raw true-colour rectangles and DesktopSize. The NAS agent opens
// only a libvirt-managed Unix socket. No TCP VNC port or clipboard relay.
const u16=n=>[n>>8&255,n&255]
const u32=n=>[n>>>24,n>>>16&255,n>>>8&255,n&255]
const read16=(b,i)=>b[i]*256+b[i+1]
const read32=(b,i)=>new DataView(b.buffer,b.byteOffset,b.byteLength).getUint32(i)
export async function rfb(link,canvas,label,ready){
 const reader=await link.stream(),ctx=canvas.getContext('2d',{alpha:false})
 let chunk=new Uint8Array()
 async function read(n){
  if(n<0||n>32*1024*1024)throw Error('控制台数据超出限制')
  const out=new Uint8Array(n)
  for(let pos=0;pos<n;){
   if(!chunk.length){
    const next=await reader.read();if(next.done)throw Error('连接已断开')
    chunk=next.value
   }
   const m=Math.min(n-pos,chunk.length)
   out.set(chunk.subarray(0,m),pos);chunk=chunk.subarray(m);pos+=m
  }
  return out
 }
 const send=b=>link.send(Uint8Array.from(b))
 function size(width,height){
  if(!width||!height||width>4096||height>4096||width*height>8192*1024)throw Error('显示分辨率超限')
  canvas.width=width;canvas.height=height;label.textContent=width+' × '+height
 }
 const welcome=new TextDecoder().decode(await read(12))
 if(welcome!=='RFB 003.008\n')throw Error('需要 RFB 3.8 图形服务')
 await link.send(utf8.encode(welcome))
 const count=(await read(1))[0]
 if(!count||!(await read(count)).includes(1))throw Error('仅限专用 Unix 套接字的本地图形服务')
 await send([1])
 if(read32(await read(4),0)!==0)throw Error('图形握手失败')
 await send([1])
 const init=await read(24),n=read32(init,20)
 if(n>65536)throw Error('控制台名称过长')
 await read(n);size(read16(init,0),read16(init,2))
 // Little-endian 32 bpp, red shift 0, green 8, blue 16.
 await send([0,0,0,0,32,24,0,1,0,255,0,255,0,255,0,8,16,0,0,0,2,0,0,2,...u32(0),...u32(-223)])
 const keyboard=new RFBKeyboard()
 canvas.onkeydown=canvas.onkeyup=e=>{
  e.preventDefault();e.stopPropagation()
  const data=keyboard.event(e)
  if(data.length)send(data).catch(()=>link.stop())
 }
 let last=0,mouse=null
 canvas.onblur=()=>{
  const data=keyboard.release()
  if(mouse){data.push(...mouse);mouse=null}
  if(data.length)send(data).catch(()=>{})
 }
 const pointer=e=>{
  if(e.type==='pointermove'&&performance.now()-last<32)return
  e.preventDefault()
  last=performance.now()
  if(e.type==='pointerdown'){canvas.focus();canvas.setPointerCapture(e.pointerId)}
  const [x,y]=guestPoint(canvas.getBoundingClientRect(),canvas.width,canvas.height,e.clientX,e.clientY)
  const buttons=(e.buttons&1)|((e.buttons&2)<<1)|((e.buttons&4)>>1)
  const packet=mask=>[5,mask,...u16(x),...u16(y)]
  mouse=buttons?packet(0):null
  send(e.type==='wheel'?[...packet(e.deltaY>0?16:8),...packet(0)]:packet(buttons)).catch(()=>link.stop())
 }
 canvas.onpointermove=canvas.onpointerup=canvas.onpointerdown=canvas.onwheel=pointer
 canvas.onpointercancel=()=>{if(mouse){send(mouse).catch(()=>{});mouse=null}}
 canvas.oncontextmenu=e=>e.preventDefault()
 if(!canvas.closest||canvas.closest('.win.active:not([hidden])'))canvas.focus()
 let full=true
 const update=()=>send([3,full?0:1,0,0,0,0,...u16(canvas.width),...u16(canvas.height)])
 await update();ready?.()
 while(!link.stopped){
  const type=(await read(1))[0]
  if(type===2)continue
  if(type===3){const n=read32(await read(7),3);if(n>1048576)throw Error('忽略超限消息');await read(n);continue}
  if(type!==0)throw Error('不支持的图形控制消息')
  full=false
  const rectangles=read16(await read(3),1)
  if(rectangles>4096)throw Error('矩形数量异常')
  for(let i=0;i<rectangles;i++){
   const b=await read(12),x=read16(b,0),y=read16(b,2),width=read16(b,4),height=read16(b,6)
   const encoding=read32(b,8)|0
   if(encoding===-223){size(width,height);full=true;continue}
   if(encoding!==0||x+width>canvas.width||y+height>canvas.height||!width||!height)throw Error('无效的 RFB 帧')
   const pixels=await read(width*height*4)
   for(let j=3;j<pixels.length;j+=4)pixels[j]=255
   ctx.putImageData(new ImageData(new Uint8ClampedArray(pixels.buffer),width,height),x,y)
  }
  await new Promise(r=>setTimeout(r,48))
  await update()
 }
}

export function openVNC(name){
 return openApp('vnc',{name})
}

export async function vncWindow(w,{name}){
 if(demo()){
  w.html(`<div class="term-start"><div>${icon('vm',42)}<h2>${esc(name)}</h2><p>演示模式没有运行虚拟机。正式安装会在此显示虚拟机画面。</p>${action('关闭控制台','closeWin','close','compact')}</div></div>`)
  return
 }
 let link,opening=false
 const stop=()=>{
  link?.stop()
  link=null
 }
 w.clean.push(stop)
 const start=async()=>{
  if(opening||w.closed||link&&!link.stopped)return
  opening=true
  w.html(`<div class="vnc-window">
   <div class="vnc-view"><canvas tabindex="0" aria-label="${esc(name)} 的控制台"></canvas></div>
   <div class="vnc-controls"><small class="vnc-state" role="status">正在连接…</small>
    <div class="toolbar wrap">${action('键入文本','text','','compact','disabled')+action('Ctrl + Alt + Del','send','','compact','disabled')+action('全屏','full','full','compact')+action('断开','disconnect','','compact')}</div>
   </div>
  </div>`)
  const canvas=$('canvas',w.body),label=$('.vnc-state',w.body)
  const text=$('[data-act=text]',w.body),special=$('[data-act=send]',w.body),disconnect=$('[data-act=disconnect]',w.body)
  let session
  w.focus=()=>canvas.focus({preventScroll:true})
  w.act=async act=>{
   if(act==='full')return canvas.requestFullscreen()
   if(act==='connect')return start()
   if(act==='disconnect'){stop();return}
   if(!session||session.stopped)return
   if(act==='text'){
    await w.dialog('模拟键盘输入',field('文本','text','','password','required maxlength="128" autocomplete="off"')+
     hint('按美式键盘逐键发送可打印字符，不包含回车。请先确认来宾系统中的输入焦点与键盘布局。'),{
     ok:'发送',submit:async x=>{if(session.stopped)throw Error('连接已断开');await session.send(Uint8Array.from(typeKeys(x.text)))}})
    if(!w.closed&&state.top===w)w.focus()
   }
   if(act==='send')await session.send(Uint8Array.from([0xffe3,0xffe9,0xffff,0xffff,0xffe9,0xffe3].flatMap((k,i)=>packet(k,i<3))))
  }
  let message='控制台已断开。虚拟机状态由虚拟机管理页显示。'
  disconnect.disabled=true
  try{
   const conn=await api('console',{kind:'vnc',name})
   session=streamSession(conn.id)
   if(w.closed)return
   link=session
   disconnect.disabled=false
   await rfb(session,canvas,label,()=>{text.disabled=special.disabled=false})
  }catch(err){
   if(!session?.stopped)message=err.message||'无法连接图形控制台'
  }finally{
   session?.stop()
   opening=false
   if(link===session)link=null
   if(!w.closed){
    text.disabled=special.disabled=true
    label.textContent=message
    disconnect.disabled=false
    disconnect.dataset.act='connect'
    disconnect.textContent='重新连接'
   }
  }
 }
 w.refresh=()=>link&&!link.stopped?w.focus():start()
 start().catch(e=>notice(e.message,true))
}
