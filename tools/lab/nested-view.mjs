// Only launched by nested.py in a fresh QEMU lab. Verify the actual guest
// and its single disk before handing the destructive key sequence to VNC.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {lstatSync, writeFileSync} from 'node:fs'
import {setTimeout as wait} from 'node:timers/promises'
import {signedInGuest} from './browser-session.mjs'

await signedInGuest(async ({js,shot,show,until,click,send,input})=>{
  const {digest,fsid,mode}=input
  const here=lstatSync('.'), verifier=lstatSync('./framecheck')
  assert(here.uid===process.getuid() && (here.mode&0o777)===0o700)
  assert(verifier.isFile() && verifier.uid===process.getuid() && !(verifier.mode&0o022))
  assert(mode==='nested' && /^[0-9a-f]{64}$/.test(digest) && fsid)
  const inventory=()=>js('return fetch("/api/host?op=vms").then(r=>r.json())')
  const {disks,volumes}=await js('return fetch("/api/host?op=inventory").then(r=>r.json())')
  assert(disks.some(d=>d.serial==='ZSLMNAS-QEMU-01'&&d.blocked&&d.mounts.includes('/')))
  assert(disks.some(d=>d.name==='vda'&&d.serial==='ZSLMNAS-DATA-1'&&d.size===20*2**30))
  assert(volumes.some(v=>v.name==='vmdata'&&v.mounted&&v.fsid===fsid))
  const empty=await inventory()
  assert(empty.features.libvirt&&!empty.vms?.length)
  let uuid
  const verify=async (iso,state,connected=false)=>{
    const {vms}=await inventory()
    assert.equal(vms.length,1)
    const [v]=vms,[disk]=v.disks
    assert(v.name==='nested' && !!v.network===connected && (!connected||v.nic==='virtio') && v.uuid && v.sha256===digest && v.iso===iso)
    assert(v.disks.length===1 && disk.slot===1 && !disk.detached && disk.size===16 &&
      disk.bus==='virtio' && disk.pool==='vmdata' && disk.fsid===fsid && disk.format==='qcow2')
    uuid??=v.uuid
    assert.equal(v.uuid,uuid)
    if (state) assert.equal(v.state,state)
    return v.state
  }
  const confirm=async fields=>{
    await show('dialog[open] button[type=submit]')
    await js(`const f=document.querySelector("dialog[open] form")
      for(const [k,v] of Object.entries(arguments[0])){
        f.elements[k].value=v
        f.elements[k].dispatchEvent(new Event("change",{bubbles:true}))
      }
      if(!f.checkValidity()||f.elements.password||f.elements.sha256)throw Error("invalid lab form")
      f.requestSubmit()`,fields||{})
    await until('return !document.querySelector("dialog[open] button[type=submit]") || !!document.querySelector("dialog[open] .form-error")?.innerText','VM operation',200)
    const error=await js('return document.querySelector("dialog[open] .form-error")?.innerText')
    if(error)throw Error(error)
  }
  const action=async name=>{
    await click('.app-vm [data-act='+name+']:not(:disabled)')
    await confirm()
  }
  const canvas='.vnc-view canvas'
  const expect=async(stage,seconds)=>{
    const end=Date.now()+seconds*1000
    while(Date.now()<end){
      await wait(stage==='finish'?3500:1800)
      const frame=await js('return document.querySelector(arguments[0]).toDataURL("image/png")',canvas)
      if(!frame.startsWith('data:image/png;base64,'))continue
      writeFileSync('live.png',Buffer.from(frame.split(',')[1],'base64'))
      const result=execFileSync('./framecheck',['live.png','reference',stage],{timeout:12000,encoding:'utf8'}).trim()
      assert.notEqual(result,'failure','nested installer reported failure')
      if(result!=='ready')continue
      console.log('OK Web VNC',stage)
      await shot('guest-'+stage)
      return
    }
    throw Error('missing VNC stage '+stage)
  }
  const enter='\ue007',left='\ue012'
  const keys=async(...list)=>{
    await js('document.querySelector(arguments[0]).focus()',canvas)
    await send('actions',{actions:[{type:'key',id:'kb',actions:list.flatMap(value=>[
      {type:'keyDown',value},{type:'pause',duration:90},{type:'keyUp',value},{type:'pause',duration:260}])}]})
  }
  try {
    await click('#dock [data-do=launch]')
    await click('#popup [data-act=vm]')
    await click('.app-vm [data-act=new]')
    await show('dialog[open] [name=path]')
    await confirm({name:'nested',path:'/vmdata/install.iso',cpus:2,memory:1536,net:'none',
      disk:16,pool0:'vmdata',format0:'qcow2',bus0:'virtio'})
    await verify(true,'running')
    await click('.app-vm [data-act=console]')
    await show(canvas)
    await expect('welcome',400)
    await click('.app-vnc [data-act=minimize]')
    await click('#dock [data-app=vnc-nested]')
    await show(canvas)
    await keys(enter)
    await expect('network',100)
    await keys(enter)
    await expect('disk',100)
    await keys(enter,enter)
    await expect('confirm',55)
    await verify(true,'running')
    await keys('v','d','a',enter,' ',enter)
    await expect('finish',900)
    await keys(left,enter)
    await wait(1200)
    await click('.app-vnc [data-act=closeWin]')
    for(let n=0;n<70&&await verify(true)!=='shut off';n++)await wait(1800)
    await verify(true,'shut off')
    await show('.app-vm [data-act=start]')
    await action('eject')
    await verify(false,'shut off')
    // The parent QEMU uses restrict=on. Do not attach any real adapter.
    const network=()=>js('return fetch("/api/host?op=vm-network").then(r=>r.json()).then(r=>r.vmNetwork)')
    const n=await network()
    assert(!n.active && !n.ports && !n.autostart && n.subnet==='192.168.122.0/24')
    await click('.app-vm [data-act=network]')
    await show('dialog[open] [name=netAction]')
    await confirm({netAction:'start'})
    assert((await network()).active)
    await click('.app-vm [data-act=edit]')
    await click('dialog[open] [data-vtab=network]')
    await show('dialog[open] [name=net]')
    await confirm({net:'virtio'})
    await verify(false,'shut off',true)
    await action('start')
    await verify(false,'running',true)
    assert.equal((await network()).ports,1)
    console.log('OK attached VirtIO Ethernet via the Web editor after offline installation')
    await click('.app-vm [data-act=console]')
    await show(canvas)
    await expect('console',420)
    await click('.app-vnc [data-act=closeWin]')
  } catch(error) {
    await shot('guest-diagnostic')
    throw error
  }
})
