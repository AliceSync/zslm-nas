import {strict as assert} from 'node:assert'
import {test} from 'node:test'
import {memberInfo} from '../internal/web/static/storage-members.js'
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

const pool={name:'bay',uuid:'diskset',level:'1',stage:'ready',disks:[
 {name:'vdb',serial:'A-01'},{name:'vdc',wwn:'WW-02'}
]}
const report={bay:[{state:'matched',current:'vdn'},{state:'matched',current:'vdm'}]}
const md={uuid:pool.uuid,level:'raid1',disks:['vdm','vdn'],size:2048,state:'clean',degraded:0}
test('offline membership never falls back to historical device names',()=>{
 for(const state of ['missing','changed','unknown','ambiguous']){
  const info=memberInfo(pool,[],{bay:[{state},report.bay[1]]})
  assert.equal(info.canMount,false)
  assert.equal(info.rows[0].current,'')
  assert.equal(info.rows[1].current,'vdm')
  assert.match(info.warning,/A-01/)
  assert.doesNotMatch(JSON.stringify(info),/vdb|vdc/)
 }
 assert.equal(memberInfo(pool,[md]).canMount,false)
 assert.equal(memberInfo(pool,[md],{bay:report.bay.slice(1)}).canMount,false)
})
test('only a unique, healthy array with the same physical members offers a mount',()=>{
 const info=memberInfo(pool,[md],report)
 assert.equal(info.canMount,true)
 assert.equal(info.warning,'')
 assert.equal(info.summary,'vdm + vdn')
 assert.equal(info.rows[1].identity,'WWN WW-02')
 for(const arrays of [[md,md],[],...[
   {state:'inactive'},{level:'raid5'},{degraded:-1},{degraded:1},{size:0},
   {disks:['vdm','vdm']},{disks:['vdm','vdc']},{uuid:'other'}
 ].map(v=>[{...md,...v}])]){
  assert.equal(memberInfo(pool,arrays,report).canMount,false)
 }
 assert.equal(memberInfo({...pool,uuid:''},[{...md,uuid:''}],report).canMount,false)
})

test('single disks and ZFS match hardware without inventing an MD identity',()=>{
 for(const level of ['single','zfs','zfs-mirror']){
  const n=level==='zfs-mirror'?2:1
  const v={...pool,level,fsid:'15',uuid:level==='single'?'':'14',disks:pool.disks.slice(0,n)}
  const members={bay:report.bay.slice(0,n)}
  const ok=memberInfo(v,[],members)
  assert.equal(ok.canMount,true)
  assert.equal(ok.warning,'')
  assert.equal(memberInfo(v,[],{}).canMount,false)
  assert.equal(memberInfo({...v,fsid:''},[],members).canMount,false)
  assert.equal(memberInfo({...v,stage:'retiring'},[],members).canMount,false)
 }
})
