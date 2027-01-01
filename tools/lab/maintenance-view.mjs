// Private QEMU, test worker and real browser. See docs/QEMU.md.
import assert from 'node:assert/strict'
import {setTimeout as wait} from 'node:timers/promises'
import {signedInGuest} from './browser-session.mjs'

await signedInGuest(async ({js,shot,show,until,click,input}) => {
  const {job,mode}=input
  assert(['compile','stop'].includes(mode))
  assert(/^[0-9a-f]{32}$/.test(job))
  const report = ()=>js('return fetch("/api/system?view=progress").then(r=>r.json()).then(r=>[r.id,r.phase,r.status])')
  assert.deepEqual(await report(),[job, mode==='stop'?'download':'install','running'])
  await click('#dock [data-app=system]')
  await click('.app-system aside [data-tab=patch]')
  await click('.app-system .os-tabs [data-tab=software]')
  await show('.app-system [data-act=stopMaintenance]')
  await click('.app-system .job-trace summary')
  await show('.app-system .job-trace[open] pre')
  const pane = 'document.querySelector(".app-system .os-pane")'
  const text = pane+'.innerText'
  assert(await js('return '+text+'.includes("系统代理")'))
  const bottom = async()=>{
    await js(`const panel=`+pane+`
      panel.scrollTop=panel.scrollHeight
      const log=panel.querySelector(".job-trace pre")
      if(log)log.scrollTop=log.scrollHeight`)
    await wait(450)
    assert(await js(`const box=`+pane+`.getBoundingClientRect()
      return ['progress','[data-act=stopMaintenance]','.job-trace[open] pre'].every(s=>{
        const r=`+pane+`.querySelector(s).getBoundingClientRect()
        return r.height>0&&r.top>=box.top-1&&r.bottom<=box.bottom+1
      })`),'progress, stop and details must all be visible')
  }
  if(mode==='compile'){
    const cpu = `return Number((`+text+`.match(/CPU 用时 ([0-9.]+) 秒/)||[])[1])||0`
    const first=await until(cpu,'worker CPU counter')
    await until('return /DKMS|编译与链接/.test('+text+')','kernel module compiler')
    await until('return !!document.querySelector(".app-system progress[value]")','real dpkg percentage')
    await until('return ('+cpu.slice('return '.length)+')>'+first,'incrementing CPU counter',45)
    await show('.app-system .job-trace[open] pre')
    await bottom()
    await shot('progress')
    console.log('PASS  Chromium saw active compiler, dpkg percentage, growing CPU, preserved details')
  } else {
    await bottom()
    await shot('download')
    await click('.app-system [data-act=stopMaintenance]')
    await show('dialog[open] button[type=submit]')
    assert.deepEqual(await report(),[job,'download','running'])
    await click('dialog[open] button[type=submit]')
    await until('return '+text+'.includes("已停止")','Web stopped result')
    assert.deepEqual(await report(),[job,'download','stopped'])
    await click('.app-system [data-act=jobHistory]')
    await show('.app-events .log-job[open][data-job="'+job+'"]')
    console.log('PASS  Chromium stopped only the blocked download and opened its exact history')
  }
})
