// Only invoked for a disposable, SPKI-pinned guest and verified local release.
import assert from 'node:assert/strict'
import {signedInGuest} from './browser-session.mjs'
import {setTimeout as wait} from 'node:timers/promises'

await signedInGuest(async ({js,send,shot,show,until,click,input})=>{
  assert.equal(input.mode,'autotask')
  assert.equal(input.version,'2.2.0-rc.1')
  await click('#shortcuts [data-app=system]')
  await click('.app-system aside [data-tab=addons]')
  await click('.app-system [data-component=autotask] [data-key=overview]')
  if (input.archive) {
    await click('.app-system .tabs [data-key=versions]')
    assert(input.archive.startsWith('/') && input.archive.endsWith('/autotask.tar.gz'))
    await show('.app-system [name=addon-version]')
    assert.equal(await js('return document.querySelector("[name=addon-version]").value'),'')
    await js('document.querySelector("[name=addon-version]").value=arguments[0]',input.version)
    await shot('addon-install')
    await click('.app-system [data-act=addon-local]')
    await show('.app-system dialog input[type=file]')
    const file=await send('element',{using:'css selector',value:'.app-system dialog input[type=file]'})
    await send('element/'+file['element-6066-11e4-a52e-4f735466cecf']+'/value',{text:input.archive})
    await click('.app-system dialog input[name=candidate]')
    await click('.app-system dialog button[type=submit]')
    await until("return document.querySelector('.app-system [data-act=addon-open]')!==null",'installation of reviewed release',80)
    assert.equal((await send('window/handles')).length,1)
    console.log('OK release explicitly selected, local upload and start in system settings')
    return
  }
  await show('.app-system [data-act=addon-open]')
  await shot('addon-active')
  await click('.app-system [data-act=addon-open]')
  await show('.app-autotask iframe')
  try {
    await until("return !!document.querySelector('.app-autotask iframe:not([hidden])')",'opaque frame',35)
  } catch(e) {
    const logs=await send('log',{type:'browser'})
    for (const entry of logs.filter(x=>x.level==='SEVERE').slice(-4)){
      console.warn(entry.source,entry.message.replaceAll(/data:[^ ]+/g,'(embedded)').slice(0,240))
    }
    throw e
  }
  assert.equal((await send('window/handles')).length,1)
  assert.deepEqual(await js(`const f=document.querySelector('.app-autotask iframe')
    return [f.sandbox.value, f.contentDocument===null, !f.src.includes('login=')]`),
    ['allow-scripts allow-downloads',true,true])
  const frame=await send('element',{using:'css selector',value:'.app-autotask iframe'})
  await send('frame',{id:frame})
  await show('#shell:not([hidden]) table.tasks')
  assert(await js(`return document.querySelector('table.tasks').innerText.includes('每日存档提醒')`))
  assert.deepEqual(await js(`const inaccessible=fn=>{try{fn();return false}catch{return true}}
    return [self.origin, inaccessible(()=>parent.document),inaccessible(()=>document.cookie),
     inaccessible(()=>sessionStorage),location.hash.includes('login='),!!document.querySelector('#token')]`),
    ['null',true,true,true,false,false])
  await wait(350)
  assert.equal(await js(`return document.querySelectorAll('.quick-tile').length`),4)
  assert(!await js(`return !!document.querySelector('.quick-tile[data-id=command],.quick-tile[data-id=script]')`))
  await shot('autotask')
  const scheme=async value=>{
    await send('goog/cdp/execute',{cmd:'Emulation.setEmulatedMedia',
      params:{features:[{name:'prefers-color-scheme',value}]}})
    await until("return document.documentElement.dataset.scheme==='"+value+"'","panel scheme "+value)
  }
  await scheme('dark')
  await wait(350)
  await shot('autotask-night')
  await click('.quick-tile[data-id=event]')
  await show('#taskName')
  assert(!await js(`return !!document.querySelector('[data-kind=command],[data-kind=script]')`))
  await shot('autotask-editor-night')
  await click('#modal [data-dismiss]')
  await until('return !document.querySelector("#modal[open]")','task editor closed')
  await scheme('light')
  await click('#scheduler')
  await click('#confirm #accept')
  await show('#scheduler.paused')
  await click('#scheduler')
  await click('#confirm #accept')
  await show('#scheduler:not(.paused)')
  await click('[data-page=settings]')
  await show('[data-rights]')
  assert(await js(`return document.querySelectorAll('[data-act=permission]:disabled').length===3
    &&!document.querySelector('[data-act=permission]:enabled')`))
  await click('[data-page=tasks]')
  await show('table.tasks')
  await send('frame',{id:null})
  await click('.app-autotask [data-act=minimize]')
  await show('.app-autotask[hidden]')
  await click('.app-system [data-act=addon-open]')
  await show('.app-autotask:not([hidden]) iframe:not([hidden])')
  await send('frame',{id:frame})
  await click('[data-act=logout]')
  await send('frame',{id:null})
  await until(`return !document.querySelector('.app-autotask') && !document.querySelector('#desktop').hidden`,'panel closed')
  assert.equal((await send('window/handles')).length,1)
  console.log('OK embedded verified UI, opaque origin, state, pause/resume, locked permissions, minimize and close')
})
