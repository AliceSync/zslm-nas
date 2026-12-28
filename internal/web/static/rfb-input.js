// RFB KeyEvent uses X11 keysyms. QEMU converts them to scancodes.
// Some virtual keyboards deliver a shifted glyph without a Shift event.
const symbols={
 Backspace:0xff08,Tab:0xff09,Enter:0xff0d,Escape:0xff1b,
 Home:0xff50,ArrowLeft:0xff51,ArrowUp:0xff52,ArrowRight:0xff53,ArrowDown:0xff54,
 PageUp:0xff55,PageDown:0xff56,End:0xff57,Insert:0xff63,Delete:0xffff,
 Shift:0xffe1,Control:0xffe3,Alt:0xffe9,Meta:0xffeb,CapsLock:0xffe5,NumLock:0xff7f,
 AltGraph:0xfe03,ScrollLock:0xff14,Pause:0xff13,PrintScreen:0xff61
}
const right={ShiftRight:0xffe2,ControlRight:0xffe4,AltRight:0xffea,MetaRight:0xffec}
const shifted="~!@#$%^&*()_+{}|:\"<>?"
const base=String.fromCharCode(96)+"1234567890-=[]\\;',./"
function keysym(e){
 if(Object.hasOwn(right,e.code)&&e.key!=='AltGraph')return right[e.code]
 if(Object.hasOwn(symbols,e.key))return symbols[e.key]
 if(/^F([1-9]|1[0-2])$/.test(e.key))return 0xffbd+Number(e.key.slice(1))
 if([...e.key].length!==1)return 0
 const n=e.key.codePointAt(0)
 return n<256?n:0x01000000+n
}
export function packet(k,value){
 return [4,value?1:0,0,0,k>>>24,k>>>16&255,k>>>8&255,k&255]
}

export class RFBKeyboard{
 down=new Map()
 event(e){
  const id=e.code||e.key
  const isDown=e.type==='keydown'
  if(!isDown){
   const k=this.down.get(id)
   this.down.delete(id)
   return k?packet(k,false):[]
  }
  let k=this.down.get(id)||keysym(e)
  if(!k)return []
  const held=[...this.down.values()]
  const hasShift=held.includes(0xffe1)||held.includes(0xffe2)
  const caps=e.getModifierState?.('CapsLock')
  const symbol=e.key.length===1?shifted.indexOf(e.key):-1
  const capital=/^[A-Z]$/.test(e.key)&&!caps
  // Keep the same keysym until release, including when Shift is released
  // before another physical key. Synthesize only missing modifiers.
  if(!hasShift&&(symbol>=0||capital)){
   // QEMU's lock-key synchronization compares keysym case to Shift.
   // Preserve uppercase for letters, use the base key for punctuation.
   k=(symbol>=0?base[symbol]:e.key).charCodeAt(0)
   this.down.set(id,k)
   return [...packet(symbols.Shift,true),...packet(k,true),...packet(symbols.Shift,false)]
  }
  this.down.set(id,k)
  return packet(k,true)
 }
 release(){
  const result=[...this.down.values()].reverse().flatMap(k=>packet(k,false))
  this.down.clear()
  return result
 }
}

export function typeKeys(str){
 if(!/^[\x20-\x7e]{1,128}$/.test(str))throw Error('仅接受 1 至 128 位可打印的英文键盘字符')
 const kb=new RFBKeyboard()
 return [...str].flatMap(key=>{
  const code='text'
  return [...kb.event({key,code,type:'keydown'}),...kb.event({key,code,type:'keyup'})]
 })
}

// Fullscreen canvas uses object-fit:contain. Translate clicks with the dark
// letterbox margins removed rather than scaling them into the guest desktop.
export function guestPoint(rect,width,height,clientX,clientY){
 const scale=Math.min(rect.width/width,rect.height/height)
 if(!(scale>0))return [0,0]
 const coord=(n,x,d,b)=>Math.max(0,Math.min(b-1,Math.floor((n-x-(d-b*scale)/2)/scale)))
 return [coord(clientX,rect.left,rect.width,width),coord(clientY,rect.top,rect.height,height)]
}
