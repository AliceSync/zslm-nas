// Exercise the recovery buttons against only the temporary, pinned QEMU
// guest with the dedicated serials in scripts/qemu.sh. No CLI targets.
import assert from 'node:assert/strict'
import {setTimeout as wait} from 'node:timers/promises'
import {signedInGuest} from './browser-session.mjs'

await signedInGuest(async ({js,shot,show,until,click,input})=>{
  const {pool,identity,mode}=input
  assert(['testmd','plain','singlez','mirror'].includes(pool) && identity)
  const inventory=()=>js('return fetch("/api/host?op=inventory").then(r=>r.json())')
  const {disks,volumes=[],arrays=[]}=await inventory()
  assert(disks.some(d=>d.serial==='ZSLMNAS-QEMU-01'&&d.blocked&&d.mounts.includes('/')))
  const members=disks.filter(d=>d.serial.startsWith('ZSLMNAS-DATA-'))
  const vol=volumes.find(v=>v.name===pool)
  assert.equal(members.length,pool==='singlez'||pool==='mirror'&&vol?.level==='zfs-mirror'?5:3)
  assert.deepEqual(members.map(d=>d.serial).sort(),Array.from({length:members.length},(_,i)=>'ZSLMNAS-DATA-'+(i+1)).sort())
  if(pool==='testmd')assert(arrays.some(a=>a.uuid===identity&&a.level==='raid5'))
  await click('#dock [data-app=storage]')
  const card='.app-storage [data-pool="'+pool+'"]'
  const button=name=>card+' [data-act='+name+']:not(:disabled)'
  const dialog='dialog[open]'
  const submit=async()=>{
    await click(dialog+' button[type=submit]')
    await until('return !document.querySelector("dialog[open]")','dialog completion',65)
  }
  const checkLayouts=async(expected)=>{
    const actual=await js('return Array.from(document.querySelectorAll("dialog[open] [name=level]"),el=>el.value)')
    assert.deepEqual(actual.sort(),expected.slice().sort())
  }
  const text=()=>js('return document.querySelector("dialog[open]").innerText')
  if(['repair','replace','restore'].includes(mode)){
    assert(vol&&!vol.mounted)
    const confirmPassword=async()=>{
      await show(dialog+' [name=password]')
      assert(!await js('return !!document.querySelector("dialog[open] [name=confirm]")'))
      await js('document.querySelector("dialog[open] form").elements.password.value=arguments[0]',input.password)
      await submit()
    }
    if(mode==='repair'){
      assert(pool==='plain'&&vol.fsid===identity&&vol.stage==='offline'&&vol.disks[0].serial==='ZSLMNAS-DATA-1')
      await click('.app-storage [data-tab=maintenance]')
      await click('.app-storage [data-act=fs-result][data-volume=plain]')
      await show(dialog+' pre')
      assert((await text()).includes('Free blocks count wrong'))
      await shot('offline-check')
      await click(dialog+' [data-act=close]')
      await click('.app-storage [data-act=fs-repair][data-volume=plain]')
      await click(dialog+' [name=backup]')
      await confirmPassword()
      console.log('PASS  offline check details, explicit ext4 repair with one password')
      return
    }
    assert(pool==='mirror'&&vol.uuid===identity&&vol.protection)
    await click(button('recover'))
    const pane='.app-storage .recovery-pane '
    if(mode==='replace'){
      await show(pane+'select[name=replaceDisk]')
      const disks=await js('const s=document.querySelector(".recovery-pane [name=replaceDisk]");s.value="vdc";return [...s.options].map(o=>o.value)')
      assert(disks.includes('vdc')&&!disks.includes('vda')&&!disks.includes('vdb')&&!disks.includes('nvme0n1'))
      await click(pane+'[data-act=replace-preview]')
      await show(dialog+' [name=accept]')
      const msg=await text()
      assert(msg.includes('ZSLMNAS-DATA-2')&&msg.includes('ZSLMNAS-DATA-3'))
      await shot('replace-preview')
      await click(dialog+' [name=accept]')
      await confirmPassword()
      await until('return !document.querySelector(".recovery-pane [data-act=replace-preview]")','replacement submitted')
      const state=await js(`const pane=document.querySelector('.recovery-pane')
         const text=pane?.innerText||''
         if(text.includes('数据仍保持离线'))return ['仅支持一个明确','成员身份','磁盘身份','配置已改变','磁盘组','挂载','文件系统','任务','卷身份','正在重建','有变化'].find(x=>text.includes(x))||'unavailable'
         if(pane?.querySelector('[data-act=recover-verify]'))return 'verify'
         if(text.includes('进度定时刷新'))return 'working'
         return 'unexpected'`)
      if(!['working','verify'].includes(state)){
        console.error('replacement follow-up state',state)
        await shot('replace-state')
      }
      assert(['working','verify'].includes(state),'replacement did not transition to rebuild or verification')
      console.log('PASS  web hardware review, protected replacement and one password',state)
    }else{
      await show(pane+'[data-act=recover-resume]')
      await shot('replace-ready')
      await click(pane+'[data-act=recover-resume]')
      await show(dialog+' button[type=submit]')
      await submit()
      await show(button('unmount'))
      console.log('PASS  web resumption after mandatory full verification')
    }
    return
  }
  if(mode==='drain'||mode==='reuse'){
    const v=volumes.find(v=>v.name===pool)
    assert(pool==='plain'&&v?.fsid===identity&&v?.disks.length===1&&v.disks[0].serial==='ZSLMNAS-DATA-1')
    const phrase=()=>js('return document.querySelector("dialog[open] .mono").innerText')
    if(mode==='drain'){
      assert(v.mounted)
      await click(card+' details summary')
      await click(button('forceDetach'))
      await show(dialog+' button[type=submit]')
      assert((await text()).includes('中止'))
      await click(dialog+' button[type=submit]')
      await show(dialog+' [name=confirm]')
      assert((await text()).includes('1 项未完成'))
      const expected=await phrase()
      assert.match(expected,/^OFFLINE plain [0-9A-F]{6}$/)
      assert(!await js('return !!document.querySelector("dialog[open] input[type=password]")'))
      await js('document.querySelector("dialog[open] [name=confirm]").value=arguments[0]',expected)
      await click(dialog+' [name=agree]')
      await submit()
      await show(button('reclaim'))
      console.log('PASS  two separate confirmations, drain pending chunks before ordinary kernel unmount')
    }else{
      assert(!v.mounted)
      await click(button('reclaim'))
      await show(dialog+' [name=disks]')
      assert.deepEqual(await js('return [...document.querySelectorAll("dialog[open] [name=disks]")].map(d=>d.value)'),['vda'])
      await click(dialog+' [name=disks]')
      await click(dialog+' button[type=submit]')
      await show(dialog+' [name=password]')
      assert(!await js('return !!document.querySelector("dialog[open] [name=confirm]")'))
      const body=await text()
      assert(body.includes('ZSLMNAS-DATA-1')&&!body.includes('ZSLMNAS-QEMU')&&!body.includes('ZSLMNAS-DATA-2'))
      await js('const f=document.querySelector("dialog[open] form");f.elements.password.value=arguments[0]',input.password)
      await click(dialog+' [name=accept]')
      await click(dialog+' button[type=submit]')
      await show(dialog+' [name=level][value=single]')
      assert.deepEqual(await js('return [...document.querySelectorAll("dialog[open] [name=disks]:checked")].map(d=>d.value)'),['vda'])
      await click(dialog+' [data-act=close]')
      console.log('PASS  reuse despite stale ext4 identity, one matching disk and fresh layout selection')
    }
  }else if(mode==='adopt'){
    assert(!volumes.some(v=>v.name===pool))
    await click('.app-storage [data-act=discover]')
    await show(dialog+' [name=token]')
    assert.equal(await js('return document.querySelector("dialog[open] [name=token]").options.length'),1)
    const body=await text()
    assert(body.includes(pool)&&body.includes(identity)&&body.includes('ZSLMNAS-DATA-')&&!body.includes('ZSLMNAS-QEMU'))
    assert(!await js('return !!document.querySelector("dialog[open] input[type=password]")'))
    if(pool==='testmd'){
      await wait(400)
      await shot('storage-recovery')
    }
    await click(dialog+' [name=agree]')
    await submit()
    await click(button('unmount'))
    await submit()
    await show(button('mount'))
    const offline=(await inventory()).volumes.find(v=>v.name===pool)
    assert(!offline.mounted && offline.stage==='offline')
    await click(button('mount'))
    await submit()
    await show(button('folder'))
    const restored=(await inventory()).volumes.find(v=>v.name===pool)
    assert(restored.mounted&&(restored.uuid||restored.fsid)===identity)
    if(pool==='singlez'){
      assert((await inventory()).features.zfs)
      await click('.app-storage [data-act=create]')
      await show(dialog+' [name=disks]')
      for(const expected of [
        ['single','zfs'],
        ['0','1','10','zfs-mirror','zfs-raidz1','zfs-stripe'],
        ['0','1','4','5','10','zfs-mirror','zfs-raidz1','zfs-raidz2','zfs-stripe'],
        ['0','1','4','5','6','10','zfs-mirror','zfs-raidz1','zfs-raidz2','zfs-raidz3','zfs-stripe']
      ]){
        await click(dialog+' [name=disks]:not(:checked)')
        await show(dialog+' [name=level][value="'+expected[0]+'"]')
        await checkLayouts(expected)
      }
      await click(dialog+' [data-act=close]')
    }
    console.log('PASS  Chromium rediscovered, adopted, unmounted and mounted',pool)
  } else {
    assert(mode==='destroy'&&pool==='testmd')
    const current=volumes.find(v=>v.name===pool)
    assert(current.mounted && current.uuid===identity && current.disks.length===3)
    assert.deepEqual(current.disks.map(d=>d.serial).sort(),members.map(d=>d.serial).sort())
    await click(card+' details summary')
    await click(button('destroyPool'))
    await show(dialog+' [name=password]')
    const body=await text()
    assert(!await js('return !!document.querySelector("dialog[open] [name=confirm]")'))
    assert(members.every(d=>body.includes(d.serial))&&!body.includes('ZSLMNAS-QEMU'))
    await js(`const f=document.querySelector('dialog[open] form')
      f.elements.password.value=arguments[0]`,input.password)
    await click(dialog+' [name=accept]')
    await submit()
    await until('return !document.querySelector('+JSON.stringify(card)+')','retired RAID 5')
    await click('.app-storage [data-act=create]')
    await show(dialog+' [name=disks]')
    assert.equal(await js('return document.querySelectorAll("dialog[open] [name=disks]").length'),3)
    for(const level of ['single','1','5']){
      await click(dialog+' [name=disks]:not(:checked)')
      await show(dialog+' [name=level][value="'+level+'"]')
    }
    await checkLayouts(['0','1','4','5','10'])
    await click(dialog+' [data-act=close]')
    console.log('PASS  retired only the disposable RAID 5 from the desktop, all members selectable again')
  }
})
