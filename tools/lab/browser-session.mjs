// Shared by the disposable QEMU browser suites. Only contact the private
// guest and this user's ChromeDriver on loopback. Keep certificate checks on.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {readFileSync, lstatSync, writeFileSync} from 'node:fs'
import {connect} from 'node:tls'
import {setTimeout as wait} from 'node:timers/promises'

const binary = process.env.BROWSER_BINARY || '/usr/bin/chromium'
const driver = Number(process.env.DRIVER_PORT || 9515)
assert(Number.isInteger(driver) && driver >= 1024 && driver < 65536)
const host = '127.0.0.1'

export async function certificate(endpoint) {
  // Trust on first boot of the checksum-verified local image. The browser
  // allows only its SPKI exception. Pin the same certificate on both boots.
  const socket = connect({host,port:endpoint,rejectUnauthorized:false,minVersion:'TLSv1.2'})
  try {
    await once(socket, 'secureConnect', {signal:AbortSignal.timeout(5000)})
    const cert = socket.getPeerX509Certificate()
    assert(cert.checkIP(host))
    return {fp:cert.fingerprint256, spki:createHash('sha256')
      .update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64')}
  } finally {
    socket.destroy()
  }
}

export async function webdriver(path, data, method=data === undefined?'GET':'POST') {
  const res = await fetch('http://'+host+':'+driver+path, {method,redirect:'error',
    body:JSON.stringify(data),headers:{'Content-Type':'application/json'},signal:AbortSignal.timeout(60000)})
  const {value} = await res.json()
  if (!res.ok) throw Error('WebDriver at '+path+' failed: '+(value?.error || res.statusText))
  return value
}

export async function browser({port,identity,lab},verify) {
  const args = ['--headless=new','--no-first-run','--no-default-browser-check','--lang=zh-CN',
    '--disable-background-networking','--disable-component-update','--disable-sync','--disable-default-apps',
    '--disable-breakpad','--disable-client-side-phishing-detection','--no-proxy-server','--disable-extensions',
    '--disable-dev-shm-usage','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    '--ignore-certificate-errors-spki-list='+identity.spki]
  const {sessionId} = await webdriver('/session',{capabilities:{alwaysMatch:{
    browserName:'chrome','goog:chromeOptions':{binary,args}}}})
  const send = (path,...rest) => webdriver('/session/'+sessionId+'/'+path,...rest)
  const js = (script,...args) => send('execute/sync',{script,args})
  const shot = async name => writeFileSync(lab+'/'+name+'.png',Buffer.from(await send('screenshot'),'base64'),{flag:'wx'})
  try {
    await send('goog/cdp/execute',{cmd:'Emulation.setDeviceMetricsOverride',
      params:{width:1440,height:900,deviceScaleFactor:1,mobile:false}})
    const url = 'https://'+host+':'+port
    await send('url',{url})
    assert.equal(await js('return location.origin'),url)
    await verify({js,shot,send})
  } finally {
    await webdriver('/session/'+sessionId,undefined,'DELETE').catch(() => console.warn('Check ChromeDriver cleanup'))
  }
}

// Stdin is a one-use JSON message from the Python harness. Temporary
// passwords never enter argv, the environment, screenshots or test logs.
export async function signedInGuest(verify) {
  assert(process.platform === 'linux' && process.getuid() !== 0)
  assert(process.env.ZSLMNAS_UI_LAB === '1' && process.env.DRIVER_PORT)
  const lab = process.argv[2]
  const out = lstatSync(lab)
  assert(out.isDirectory() && out.uid === process.getuid() && (out.mode & 0o777) === 0o700)
  const input = JSON.parse(readFileSync(0,'utf8'))
  const {port,pin,user,password} = input
  assert(/^lab[0-3]$/.test(user) && /^[a-zA-Z0-9_-]{32}$/.test(password))
  assert(Number.isInteger(port) && port >= 1024 && port <= 65535)
  const identity = await certificate(port)
  assert.equal(identity.fp.replaceAll(':','').toLowerCase(),pin)
  assert.equal((await webdriver('/status')).ready,true)
  await browser({port, identity, lab},async ({js,shot,send}) => {
    const until = async (script, label, seconds=30)=>{
      const end = Date.now()+seconds*1000
      while (Date.now()<end) {
        const result = await js(script)
        if(result) return result
        await wait(500)
      }
      throw Error('Timed out waiting for '+label)
    }
    const show = s => until('return !!document.querySelector('+JSON.stringify(s)+')',s)
    const click = async sel => {
      await show(sel)
      await js('document.querySelector(arguments[0]).click()',sel)
    }

    await show('#login .welcome')
    assert.deepEqual(await js('return fetch("/api/session").then(r=>r.json()).then(r=>[r.managed,!!r.demo,!!r.setup])'),[true,false,false])
    await js(`const f=document.querySelector('#login .welcome')
      if(f.elements.repeat)throw Error('unexpected setup form')
      f.elements.user.value=arguments[0]
      f.elements.password.value=arguments[1]
      f.requestSubmit()`,user,password)
    await show('#desktop-widget .widget-live')
    let failure
    try{await verify({js,shot,show,until,click,send,input})}catch(e){failure=e}
    const errors=(await send('log',{type:'browser'})).filter(x=>x.level==='SEVERE')
    // Never dump console strings, user data, URLs with queries or credentials.
    for(const event of errors.slice(0,8)){
      const text=String(event.message)
      const route=text.match(/https:\/\/127\.0\.0\.1:\d+(\/(?:api\/[a-z-]{1,28}|[a-z-]{1,28}\.(?:js|css)))(?:[?\s:]|$)/)?.[1]
      const action=text.match(/[?&]op=([a-z-]{1,28})(?:[&\s]|$)/)?.[1]
      const type=text.match(/\b(?:[45]\d\d|net::ERR_[A-Z_]+|TypeError|ReferenceError|SyntaxError|RangeError)\b/)?.[0]
      console.error('SEVERE',route||'browser',action||'-',type||'other')
    }
    if(failure)throw failure
    assert.equal(errors.length,0,'unexpected severe browser errors')
  })
}
