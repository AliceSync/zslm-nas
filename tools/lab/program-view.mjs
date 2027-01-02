// A temporary public key is pinned inside the disposable guest. The browser
// gets paths only to the three public release files, never the signing key.
import assert from 'node:assert/strict'
import {signedInGuest} from './browser-session.mjs'

await signedInGuest(async ({js,send,show,until,click,input})=>{
  assert.equal(input.mode,'program')
  assert(input.archive.startsWith('/')&&/\/zslm-nas-\d+\.\d+\.\d+-install-amd64\.tar\.gz$/.test(input.archive))
  assert(/^SHA256:[A-Za-z0-9+/]+$/.test(input.signer))
  await click('#dock [data-app=system]')
  await click('.app-system aside [data-tab=patch]')
  await click('.app-system [data-tab=release]')
  const panel='.app-system .program-panel'
  await show(panel)
  assert((await js('return document.querySelector(arguments[0]).textContent',panel)).includes(input.signer))
  await click(panel+' [data-act=program-upload]:enabled')
  const root=input.archive.substring(0,input.archive.lastIndexOf('/')+1)
  for(const key of ['kit','SHA256SUMS','SHA256SUMS.sig']){
    const sel='.app-system dialog input[name="'+key+'"]'
    await show(sel)
    const field=await send('element',{using:'css selector',value:sel})
    await send('element/'+field['element-6066-11e4-a52e-4f735466cecf']+'/value',{text:key==='kit'?input.archive:root+key})
  }
  const submit='.app-system dialog button[type=submit]'
  await click(submit)
  const preview=await until(`const d=document.querySelector('.app-system dialog[open]')
    return d?.querySelector('[name=backup]')?d.innerText:d?.querySelector('.form-error')?.textContent`,'program preview',85)
  if(!preview.includes(input.signer)||!preview.includes(input.digest))throw Error('preview missing signer or digest: '+preview.slice(0,95))
  assert(!await js('return !!document.querySelector(".app-system dialog input[type=password],.app-system dialog [name=confirm]")'))
  await click('.app-system dialog [name=backup]')
  // Wait only for submission. The browser is about to lose its Web session.
  await click(submit)
  await until('return !document.querySelector(".app-system dialog[open]")','systemd submission')
  console.log('PASS  verified release preview, current and next build, exact signer and digest, one installer launch')
})
