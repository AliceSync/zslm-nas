import {strict as assert} from 'node:assert'
import {test} from 'node:test'
import {guestPoint,packet,RFBKeyboard,typeKeys} from '../internal/web/static/rfb-input.js'

test('virtual keyboard emits US shifted characters with explicit modifiers',()=>{
 const shift=0xffe1
 for(const [glyph,key] of [['_','-'],['A','A'],['!','1'],['|','\\'],['"',"'"],['~',String.fromCharCode(96)],['?','/'],['}',']']]){
  const k=key.charCodeAt(0)
  assert.deepEqual(typeKeys(glyph),[...packet(shift,true),...packet(k,true),...packet(shift,false),...packet(k,false)])
 }
 for(const str of ['', '中文', 'text\r', '\t','a'.repeat(129)])assert.throws(()=>typeKeys(str))
 assert.equal(typeKeys('user_01').filter((x,i)=>i%8===0&&x===4).length,16)
})
test('physical Shift stays down and blur releases all tracked keys',()=>{
 const kb=new RFBKeyboard()
 function down(key,code){return kb.event({type:'keydown',key,code})}
 assert.deepEqual(down('Shift','ShiftLeft'),packet(0xffe1,true))
 assert.deepEqual(down('_','Minus'),packet(95,true))
 assert.deepEqual(kb.event({key:'Shift',code:'ShiftLeft',type:'keyup'}),packet(0xffe1,false))
 assert.deepEqual(kb.event({key:'-',code:'Minus',type:'keyup'}),packet(95,false))
 assert.deepEqual(down('Control','ControlRight'),packet(0xffe4,true))
 assert.deepEqual(down('F12','F12'),packet(0xffc9,true))
 assert.deepEqual(kb.release(),[...packet(0xffc9,false),...packet(0xffe4,false)])
 assert.deepEqual(kb.release(),[])
})
test('fullscreen letterbox preserves actual target coordinates',()=>{
 const box={width:1600,height:900,left:0,top:30}
 assert.deepEqual(guestPoint(box,800,600,200,30),[0,0])
 assert.deepEqual(guestPoint(box,800,600,500,630),[200,400])
 assert.deepEqual(guestPoint(box,800,600,1570,930),[799,599])
 assert.deepEqual(guestPoint({width:400,height:600,left:0,top:0},800,600,300,300),[600,300])
})
