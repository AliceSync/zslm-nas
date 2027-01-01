// Real first registration, RAID 1 or nested libvirt only in a fresh, private QEMU child.
// --entry needs no data disks and follows a real reboot initiated from the desktop.
// Usage and space requirements in tools/README.md.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {createHash, randomBytes} from 'node:crypto'
import {once} from 'node:events'
import {chmodSync, constants, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readFileSync, rmSync, statfsSync, unlinkSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:net'
import {dirname, resolve} from 'node:path'
import {setTimeout as wait} from 'node:timers/promises'
import {browser, certificate, webdriver} from './browser-session.mjs'
import {fileURLToPath} from 'node:url'

const [mode, source, digest, target, isoDigest] = process.argv.slice(2)
const raw = source?.endsWith('.img')
const withVM = mode === '--vm'
const entry = mode === '--entry'
assert(process.platform === 'linux' && process.getuid() !== 0, 'run as an ordinary Linux user')
assert(((process.argv.length === 6 && (mode === '--raid1' || entry)) ||
  (process.argv.length === 7 && withVM && /^[a-f0-9]{64}$/.test(isoDigest))) &&
  (raw || source.endsWith('.img.xz')) && /^[a-f0-9]{64}$/.test(digest),
  'usage: node tools/lab/smoke-host.mjs --entry|--raid1|--vm RELEASE.img[.xz] SHA256 NEW_LAB [ISO_SHA256]')
// Match qemu.sh. Never let the resource-saving option weaken the empty
// disk and exact-size checks on both sides of the guest boundary.
const dataSize = mode === '--raid1' ? process.env.ZSLMNAS_VM_DATA_GIB || '20' : '20'
assert(/^([2-9]|1[0-9]|20)$/.test(dataSize),'ZSLMNAS_VM_DATA_GIB must be 2..20')
const dataBytes = Number(dataSize)*2**30
assert(lstatSync(source).isFile(), 'expected a regular image file')
const root = fileURLToPath(new URL('../../', import.meta.url))
const version = execFileSync(root+'scripts/version.sh', {encoding:'utf8'}).trim()
const host = '127.0.0.1'
const lab = resolve(target)
assert(!lab.includes(',') && !/^\/(dev|proc|sys)(\/|$)/.test(lab))
process.umask(0o077)
mkdirSync(lab, {mode:0o700})
const work = mkdtempSync(lab+'/run-')
const vm = work+'/vm'
const stored = work+'/verified.img.xz'
const image = work+'/verified.img'
const monitor = (...args) => execFileSync('python3', ['-I', root+'tools/lab/monitor.py', vm, ...args],
  {encoding:'utf8', timeout:30000}).trim()
const pass = () => randomBytes(24).toString('hex')
const web = pass(), sample = '作死Nas存储测试 '+pass()
let identity, fsid, mdid, child, port, alternate

function prepare() {
  const fs = statfsSync(work)
  const space = withVM || entry ? 12 : Math.max(12,2*Number(dataSize)+5)
  assert(fs.bavail * fs.bsize >= space*2**30, 'allow at least '+space+' GiB for this lab')
  if (raw) {
    assert.equal(lstatSync(source).size,16*2**30,'expected a 16 GiB builder disk')
    execFileSync('cp',['--sparse=always','--reflink=auto','--',source,image])
    assert.equal(execFileSync('sha256sum',['verified.img'],{cwd:work,encoding:'utf8'}).split(' ')[0],digest,'raw disk SHA-256 mismatch')
    return
  }
  copyFileSync(source, stored, constants.COPYFILE_EXCL)
  const actual = execFileSync('sha256sum', ['verified.img.xz'], {cwd:work,encoding:'utf8'}).split(' ')[0]
  assert.equal(actual, digest, 'compressed image SHA-256 mismatch')
  // Keep zero-filled space sparse. This test covers the default 16 GiB image.
  const list = execFileSync('xz', ['--robot','--list',stored], {encoding:'utf8'})
  const totals = list.split('\n').find(line => line.startsWith('totals\t'))
  assert.equal(Number(totals?.split('\t')[4]), 16*2**30, 'expected the 16 GiB release disk')
  execFileSync('bash', ['-euo','pipefail','-c',
    'xz -dc verified.img.xz | cp --sparse=always /dev/stdin verified.img'], {cwd:work})
  unlinkSync(stored)
  assert.equal(lstatSync(image).size, 16*2**30)
}

function blank() {
  assert.equal(readFileSync(vm+'/storage','utf8'), entry?'virtio 0\n':withVM?'nvme 1\n':'nvme 2\n')
  if (entry) return
  for (const n of withVM?[1]:[1,2]) {
    const st = lstatSync(vm+'/data'+n+'.img')
    assert(st.isFile() && st.size === dataBytes && st.nlink === 1 && st.blocks === 0,
      'expected empty private virtual disks')
  }
}

function makeTestCD() {
  // Only GRUB and its disk marker are copied from the verified release.
  // No guest OS, network, installation hooks or disk-writing commands.
  const iso = resolve(dirname(source),raw?'install.iso':'zslm-nas-'+version+'-install-amd64.iso')
  assert(lstatSync(iso).isFile())
  copyFileSync(iso,work+'/install.iso',constants.COPYFILE_EXCL)
  assert.equal(execFileSync('sha256sum',['install.iso'],{cwd:work,encoding:'utf8'}).split(' ')[0],
    isoDigest,'installer ISO SHA-256 mismatch')
  const run = args => execFileSync('xorriso',args,{cwd:work,stdio:['ignore','ignore','pipe']})
  const grub = 'boot/grub/i386-pc'
  mkdirSync(work+'/cd/boot/grub',{recursive:true})
  run(['-osirrox','on','-indev','install.iso','-extract','/.disk','cd/.disk',
    '-extract','/'+grub,'cd/'+grub])
  for (const folder of ['.disk',grub]) chmodSync(work+'/cd/'+folder,0o700)
  unlinkSync(work+'/install.iso')
  writeFileSync(work+'/cd/boot/grub/grub.cfg',[
    'set default=0', 'set timeout=-1', 'set menu_color_normal=white/black',
    'set menu_color_highlight=white/blue',
    "menuentry 'ZSLM NAS lab - isolated guest online - Enter to power off' {",
    '  halt','}',''].join('\n'))
  run(['-as','mkisofs','-R','-V','ZSLMNAS_LAB','-b',grub+'/eltorito.img','-no-emul-boot',
    '-boot-load-size','4','-boot-info-table','--grub2-boot-info','-o','lab.iso','cd'])
  const cd = readFileSync(work+'/lab.iso')
  assert(cd.length<12*2**20 && cd.toString('ascii',32769,32774)==='CD001')
  console.log('OK temporary boot CD made from the verified ISO')
  return cd
}

async function webSSH({js,click,until,shot,show,session}) {
  assert.equal(session.ssh,'labowner')
  await click('#dock [data-do=launch]')
  await click('#popup [data-act=terminal]')
  await show('.app-terminal .term-input')
  assert(!(await js('return !!document.querySelector("dialog[open] [name=password]")')),'unexpected SSH password dialog')
  const line = (text,pane='1') => js(`const e=document.querySelector('[data-ssh-pane="'+arguments[1]+'"] .term-input')
    e.value=arguments[0]
    e.dispatchEvent(new Event('input'))
    e.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',cancelable:true}))`,text,pane)
  const output = 'document.querySelector(`[data-ssh-pane="1"] .terminal`).textContent'
  await until('return /labowner@[^ ]+.*\\$/.test('+output+')',40)
  await line("printf 'USER=%s UID=%s\\n' \"$(id -un)\" \"$(id -u)\"")
  await until('return /USER=labowner UID=[1-9][0-9]{3,}/.test('+output+')',30)
  // Check both live PTYs. Opening a second tab must neither replace the
  // cookie-backed first session nor attach to its running shell.
  await line('export ZSLM_SESSION_MARK=first')
  await click('[data-window=terminal] [data-act=newTab]')
  await show('[data-ssh-pane="2"] .term-input')
  const second = 'document.querySelector(`[data-ssh-pane="2"] .terminal`).textContent'
  await until('return /labowner@[^ ]+.*\\$/.test('+second+')',40)
  await line("printf 'TWO=%s MARK=%s\\n' \"$(id -un)\" \"$ZSLM_SESSION_MARK\"",'2')
  await until('return /TWO=labowner MARK=\\s*(?:\\n|labowner@|$)/.test('+second+')',30)
  assert(!await js('return '+output+'.includes("TWO=labowner")'))
  assert.equal(await js('return document.querySelectorAll(".app-terminal").length'),1)
  await click('[data-ssh-tab="1"] [role=tab]')
  await show('[data-ssh-pane="1"] .term-input')
  await shot('web-ssh')
  await click('[data-ssh-tab="2"] [data-act=closeSSH]')
  await until('return document.querySelectorAll(".ssh-pane").length===1',15)
  await line("printf 'ONE=%s\\n' \"$ZSLM_SESSION_MARK\"")
  await until('return '+output+'.includes("ONE=first")',25)
  console.log('OK two independent SSH sessions, closing one preserved the first shell')
  await line('sudo -k -p "Verify account: " id')
  await until('return '+output+'.trimEnd().endsWith("Verify account:")',30)
  await line(web)
  await until('return '+output+'.includes("uid=0(root)")',45)
  assert(!(await js('return '+output+'.includes(arguments[0])',web)), 'unexpected password echo')
  await line('exit')
  await until('return document.querySelector(".app-terminal .term-input").disabled',30)
  console.log('OK Web SSH logged in as the administrator’s non-root system account')
}

async function webReboot({click,js,show,shot,until,state}) {
  await click('.app-terminal [data-act=closeWin]')
  await click('#bar [data-do=user]')
  await click('#popup [data-act=power]')
  await click('#popup [data-act=reboot]')
  await show('dialog[open] button[type=submit]')
  assert.equal(await js('return !!document.querySelector("dialog[open] input")'),false)
  assert.deepEqual(await certificate(port),identity)
  assert.equal(monitor('status'),'running')
  await click('dialog[open] button[type=submit]')
  // Do not report a refused reboot as a missing animation. The lab uses
  // only disposable guest data and prints the power dialog error, never
  // the ticket, response headers, terminal contents or other form fields.
  const powerError='document.querySelector("dialog[open] .form-error")?.textContent?.trim()'
  await until('return !!document.querySelector(".reboot-panel .reboot-orbit") || !!'+powerError,30)
  await until(`return ['waiting','offline','uncertain'].includes(document.querySelector('.reboot-panel')?.dataset.phase) || !!${powerError}`,50)
  const reason=await js('return '+powerError+' || ""')
  if(reason)throw Error('Guest rejected reboot: '+reason.slice(0,160))
  assert(await js('return !!document.querySelector(".reboot-panel .reboot-orbit")'))
  await shot('reboot')
  await until(`return !!document.querySelector('.reboot-panel[data-phase=ready]')`,580)
  assert.deepEqual(await certificate(port),identity)
  assert.equal(monitor('status'),'running')
  await shot('online')
  await click('.reboot-panel .reboot-actions button')
  await until(`return !document.querySelector('#login')?.hidden && !!document.querySelector('#login .welcome')`)
  const info = await state()
  assert(info.managed && !info.setup && !info.role && !info.demo && info.version===version)
  await wait(700)
  await shot('sign-in')
  console.log('OK Web reboot, waiting panel, verified new boot and return to login')
}

// Use explicit QEMU forwardings, never the raw guest URLs, which could
// accidentally point at unrelated host services. Browser cookies are scoped
// to the pinned local host. Only the new guest listener may confirm a trial.
async function checkPorts({js,send,show,click,until}) {
  const status = () => js('return fetch("/api/entrance").then(r=>r.json())')
  const trial = async (next, switchWindow=false) => {
    if (!await js('return !!document.querySelector(".app-system.active")')) {
      await click('#dock [data-do=launch]')
      await click('#popup [data-act=system]')
    }
    await click('.app-system [data-tab=access]')
    if(switchWindow)await js(`const original=window.fetch
      window.fetch=async function(url,opts){
        const response=await original.apply(this,arguments)
        if(url==='/api/entrance'&&opts?.method==='GET'){
          window.fetch=original
          await new Promise(resolve=>{window.deliverPortStatus=resolve})
        }
        return response
      }`)
    await click('.app-system [data-act=ports]')
    if(switchWindow){
      await until('return !!window.deliverPortStatus',15)
      await click('#dock [data-do=launch]')
      await click('#popup [data-act=storage]')
      await show('.app-storage.active')
      await js('window.deliverPortStatus();delete window.deliverPortStatus')
    }
    await show('.app-system dialog[open] input[name=port]')
    if(switchWindow){
      assert(await js('return !!document.querySelector(".app-storage.active")&&!document.querySelector(".app-storage dialog")'))
      await click('.app-storage [data-act=closeWin]')
      console.log('OK port status stayed in its original window after delayed response')
    }
    await js(`const f=document.querySelector("dialog[open] form")
      f.elements.port.value=arguments[0]
      f.elements.port.dispatchEvent(new Event("input"))
      if(f.elements.password)throw Error("unexpected password prompt")
      f.elements.from443.checked=false
      f.requestSubmit()`,next)
    await show('dialog[open] footer a[target=_blank]')
    const dest = await js('return document.querySelector("dialog[open] footer a").href')
    assert.equal(dest,'https://'+host+(next===443?'':':'+next)+'/#web-port')
    const candidate = await status()
    assert(candidate.trialId && candidate.trial.port===next && !candidate.reached)
    return candidate.trialId
  }
  const confirm = async (external,next,id) => {
    assert.deepEqual(await certificate(external),identity)
    const url = 'https://'+host+':'+external
    await send('url',{url:url+'/#web-port'})
    await show('dialog[open] [data-act=cancelPort]')
    assert.equal(await js('return document.querySelector("dialog[open] .codebox").innerText'),url)
    const candidate = await status()
    assert(candidate.reached && candidate.trialId===id && candidate.trial.port===next)
    await click('dialog[open] button[type=submit]')
    await until('return !document.querySelector("dialog[open]") && !location.hash')
    const result = await status()
    assert(result.port===next && !result.trial && !result.from443)
  }
  const primary = await send('window')
  const first = await trial(10443,true)
  await click('dialog[open] [data-act=cancelPort]')
  await until('return !document.querySelector("dialog[open]")')
  assert(!(await status()).trial)
  const second = await trial(10443)
  assert.notEqual(second,first)
  const {handle} = await send('window/new',{type:'tab'})
  await send('window',{handle})
  await confirm(alternate,10443,second)
  const back = await trial(443)
  await send('window',undefined,'DELETE')
  await send('window',{handle:primary})
  // Force a fresh navigation instead of changing only the URL fragment.
  await send('url',{url:'about:blank'})
  await confirm(port,443,back)
  await show('#desktop-widget .widget-live')
  console.log('OK two-tab settings, cancellation, NAT-aware confirmation, 10443 without redirect and return to 443')
}

async function nestedVM({js,send,shot,click,show,until,session}) {
  await webSSH({js,click,until,shot,show,session})
  const cd = makeTestCD()
  const sha = createHash('sha256').update(cd).digest('hex')
  const code = await js(`return fetch('/api/files?path=%2Fscratch%2Flab.iso',{
      method:'PUT',headers:{'X-ZSLM-NAS':'1','X-CSRF-Token':arguments[1],'Content-Type':'application/octet-stream'},
      body:Uint8Array.from(atob(arguments[0]),x=>x.charCodeAt(0))
    }).then(r=>r.status)`,cd.toString('base64'),session.csrf)
  assert([200,201,204].includes(code),'CD upload failed')
  const inventory = () => js('return fetch("/api/host?op=vms").then(r=>r.json())')
  const empty = await inventory()
  assert(empty.features.libvirt && !empty.vms?.length)
  await click('#dock [data-do=launch]')
  await click('#popup [data-act=vm]')
  await click('.app-vm [data-act=new]')
  await show('dialog[open] [name=path]')
  const fill = async fields => js(`const f=document.querySelector("dialog[open] form")
    for(const [k,v] of Object.entries(arguments[0]))f.elements[k].value=v
    if(!f.checkValidity())throw Error("invalid lab form")
    if(f.elements.password)throw Error("unexpected password prompt")
    f.requestSubmit()`,fields)
  const completed = async () => {
    await until('return !document.querySelector("dialog[open] button[type=submit]") || !!document.querySelector("dialog[open] .form-error")?.innerText',180)
    const error = await js('return document.querySelector("dialog[open] .form-error")?.innerText')
    if (error) throw Error(error)
  }
  await fill({name:'labguest',path:'/scratch/lab.iso',cpus:1,memory:512,disk:4,format0:'raw',net:'none'})
  await completed()
  await show('.app-vm [data-act=console]')
  const running = (await inventory()).vms
  assert.equal(running.length,1)
  const guest = running[0]
  assert(guest.name==='labguest' && !guest.network && guest.state==='running' && guest.iso &&
    guest.sha256===sha && guest.uuid && guest.disks.length===1 && guest.disks[0].size===4 && guest.disks[0].format==="raw" && guest.memory===512 && guest.cpus===1)
  console.log('OK real libvirt guest started, isolated network, verified CD and 4 GiB VirtIO disk')
  await shot('vm-running')
  // This path runs only in the new, private, checksum-verified QEMU child.
  const power = action => js(`return fetch('/api/power',{method:'POST',
    headers:{'Content-Type':'application/json','X-ZSLM-NAS':'1','X-CSRF-Token':arguments[0]},
    body:JSON.stringify({action:arguments[1],confirm:arguments[1].toUpperCase()})
    }).then(async r=>[r.status,await r.json()])`,session.csrf,action)
  assert.deepEqual(await certificate(port),identity)
  assert.equal(monitor('status'),'running')
  for (const action of ['reboot','poweroff']) {
    const [status,result] = await power(action)
    assert(status===400 && result.error?.includes('关闭所有运行中或暂停的虚拟机'),'expected host power guard for '+action)
    assert.equal(monitor('status'),'running')
    const [current] = (await inventory()).vms
    assert(current.uuid===guest.uuid && current.state==='running')
    console.log('OK NAS '+action+' rejected while the guest was running')
  }
  await click('.app-vm [data-act=console]')
  await show('.vnc-view canvas')
  try {
    await until(`const c=document.querySelector(".vnc-view canvas")
      if(!c || c.width<600 || c.height<350)return false
      const p=c.getContext("2d").getImageData(0,0,c.width,c.height).data
      let blue=0,white=0
      for(let i=0;i<p.length;i+=16){
        if(p[i+2]>100&&p[i]<65&&p[i+1]<65)blue++
        if(p[i]>160&&p[i+1]>160&&p[i+2]>160)white++
      }
      return blue>700 && white>200`,180)
  } catch (error) {
    await shot('vm-troubleshooting')
    throw error
  }
  await wait(900)
  await shot('vm-console')
  console.log('OK GRUB menu visible through the Web VNC console')
  await js('document.querySelector(".vnc-view canvas").focus()')
  await send('actions',{actions:[{type:'key',id:'kb',actions:[
    {type:'keyDown',value:'\uE007'},{type:'keyUp',value:'\uE007'}]}]})
  for (let i=0;i<50;i++) {
    await wait(1600)
    const [current]=(await inventory()).vms
    assert.equal(current.uuid,guest.uuid)
    if (current.state==='shut off') {
      console.log('OK console Enter reached GRUB, nested guest powered off')
      const [status,reply] = await power('poweroff')
      assert(status===200 && reply.ok, 'NAS poweroff failed after guest shutdown')
      console.log('OK NAS shutdown accepted after the guest stopped')
      return
    }
  }
  throw Error('GRUB power off timed out')
}

async function verify(reboot) {
  await browser({port, identity, lab}, async ({send,js,shot}) => {
    const until = async (script, seconds=90) => {
      const end = Date.now()+seconds*1000
      while (Date.now()<end) {
        assert.equal(child.exitCode,null)
        if (await js(script)) return
        await wait(400)
      }
      throw Error('Timed out waiting for an element in the guest')
    }
    const show = sel => until('return !!document.querySelector('+JSON.stringify(sel)+')')
    const click = async sel => {
      await show(sel)
      await js('document.querySelector(arguments[0]).click()',sel)
    }
    const state = () => js('return fetch("/api/session").then(r=>r.json())')
    const inventory = (op='inventory') => js('return fetch("/api/host?op="+arguments[0]).then(r=>r.json())',op)
    await show('#login .welcome')
    const init = await state()
    assert(init.managed && !init.demo && init.setup === !reboot && init.version === version)
    if (!reboot) {
      await show('#login .enroll')
      await js('return document.fonts.ready.then(()=>true)')
      await wait(500)
      await shot('setup')
    }
    const capture = name => {
      monitor('shot',name+'.png')
      copyFileSync(vm+'/'+name+'.png',lab+'/'+name+'.png',constants.COPYFILE_EXCL)
    }
    // A successful HTTPS handshake can precede the next independent
    // getty refresh. Allow one display cycle before keeping the screenshot.
    await wait(6000)
    capture(reboot?'reboot-login':'login')
    if (!reboot) {
      // A blank login line must not switch to a separate screen.
      monitor('key','ret')
      await wait(1400)
      capture('login-enter')
    }
    await js(`const f=document.querySelector("#login .welcome")
      f.elements.user.value="labowner"
      f.elements.password.value=arguments[0]
      if(arguments[1]){
        if(f.elements.token)throw Error("unexpected setup code")
        f.elements.repeat.value=arguments[0]
        if(f.elements.systemPassword||f.elements.repeatSystem)throw Error('unexpected separate SSH password')
      }
      f.requestSubmit()`,web,!reboot)
    await until('return document.querySelector("#login")?.hidden')
    if (!reboot) {
      await send('refresh',{})
      await show('#desktop-widget .widget-live')
    }
    const session = await state()
    assert.equal(session.role,'admin')
    assert.equal(session.setup,false)
    if (entry) {
      assert.deepEqual(await certificate(port),identity)
      const disks = (await inventory()).disks
      assert.equal(disks.length,1)
      assert(disks[0].serial==='ZSLMNAS-QEMU-01' && disks[0].blocked && disks[0].mounts.includes('/'))
      await webSSH({js,click,until,shot,show,session})
      return webReboot({click,js,show,shot,until,state})
    }
    if (withVM) {
      await checkPorts({js,send,show,click,until})
      await click('#dock [data-do=launch]')
      await click('#popup [data-act=storage]')
      const initial=await inventory()
      assert(!initial.volumes?.length)
      const available=initial.disks.filter(d=>!d.blocked)
      assert.equal(available.length,1)
      assert(available[0].serial==='ZSLMNAS-DATA-1' && available[0].name==='vda' && available[0].size===dataBytes)
      assert(initial.disks.some(d=>d.serial==='ZSLMNAS-QEMU-01' && d.blocked && d.mounts.includes('/')))
      await click('.app-storage [data-act=create]')
      await click('dialog[open] input[value=vda]')
      await js('document.querySelector("dialog[open] input[name=name]").value="scratch"')
      await click('dialog[open] button[type=submit]')
      await show('dialog[open] [name=confirm]')
      const phrase = await js('return document.querySelector("dialog[open] .mono").innerText')
      assert.match(phrase,/^ERASE scratch [0-9A-F]{6}$/)
      assert.deepEqual(await certificate(port),identity)
      assert.equal(monitor('status'),'running')
      blank()
      await js(`const f=document.querySelector("dialog[open] form")
        f.elements.confirm.value=arguments[0]
        f.elements.password.value=arguments[1]
        f.elements.accept.checked=true
        f.requestSubmit()`,phrase,web)
      await show('.app-storage [data-pool=scratch]')
      await click('.app-storage [data-act=prepareZFS]')
      await show('dialog[open] [name=names]')
      assert.equal(await js('return document.querySelector("dialog[open] [name=names]").value'),
        'linux-headers-amd64 zfs-dkms zfsutils-linux')
      await click('dialog[open] footer [data-act=close]')
      await until('return !document.querySelector("dialog[open]")')
      await click('.app-system [data-act=closeWin]')
      await click('.app-storage [data-act=closeWin]')
      console.log('OK OpenZFS setup from storage, three package names and cancellation without installation')
      return nestedVM({js,send,shot,click,show,until,session})
    }
    await click('#dock [data-do=launch]')
    await click('#popup [data-act=storage]')
    await show('.app-storage [data-act=create]')
    if (!reboot) {
      const disks = (await inventory()).disks
      const data = disks.filter(d=>!d.blocked).sort((a,b)=>a.serial.localeCompare(b.serial))
      assert.deepEqual(data.map(d=>d.serial),['ZSLMNAS-DATA-1','ZSLMNAS-DATA-2'])
      assert(data.every(d=>d.size===dataBytes && d.sequence && /^vd[ab]$/.test(d.name)))
      assert(disks.some(d=>d.serial==='ZSLMNAS-QEMU-01' && d.blocked && d.mounts.includes('/')))
      console.log('OK browser enrollment, refresh, protected system and two new QEMU disks')
      await click('.app-storage [data-tab=disks]')
      await show('.app-storage table')
      await shot('inventory')
      await click('.app-storage [data-tab=pools]')
      await click('.app-storage [data-act=create]')
      await show('dialog[open] [name=disks]')
      const levels = () => js('return Array.from(document.querySelectorAll("dialog[open] [name=level]"), el => el.value)')
      assert.deepEqual(await levels(),[])
      await click('dialog[open] input[value="'+data[0].name+'"]')
      assert.deepEqual(await levels(),['single'])
      await click('dialog[open] input[value="'+data[1].name+'"]')
      assert.deepEqual(await levels(),['1','10','0'])
      assert.equal(await js('return document.querySelector("dialog[open] [name=level]:checked")?.value'),'1')
      console.log('OK disk-first layout choices on two '+dataSize+' GiB blank drives')
      await js('document.querySelector("dialog[open] [name=name]").value="testmd"')
      await click('dialog[open] button[type=submit]')
      await show('dialog[open] [name=confirm]')
      const phrase = await js('return document.querySelector("dialog[open] .mono").innerText')
      assert.match(phrase,/^ERASE testmd [0-9A-F]{6}$/)
      const txt = await js('return document.querySelector("dialog[open]").innerText')
      assert(txt.includes('ZSLMNAS-DATA-1') && txt.includes('ZSLMNAS-DATA-2') &&
        !txt.includes('ZSLMNAS-QEMU') && txt.includes('RAID 1'))
      assert.deepEqual(await certificate(port),identity)
      assert.equal(monitor('status'),'running')
      blank()
      await js(`const f=document.querySelector("dialog[open] form")
        f.elements.confirm.value=arguments[0]
        f.elements.password.value=arguments[1]
        f.elements.accept.checked=true
        f.requestSubmit()`,phrase,web)
      await until('return !!document.querySelector(".app-storage [data-pool=testmd]")',240)
      console.log('OK RAID 1 created through the guest UI, waiting for synchronization')
    }
    let r, lastState
    const end = Date.now()+1800_000
    for (;;) {
      r = await inventory('monitor')
      const ar = r.arrays?.[0]
      const stage = ar?.sync || 'starting'
      if (stage !== lastState) console.log('RAID synchronization:',stage)
      if (!lastState && !reboot && stage === 'resync') {
        await until('return document.querySelector(".app-storage [data-pool=testmd]")?.innerText.includes("初次同步")',45)
        assert.equal(await js('return !!document.querySelector(".app-storage [data-pool=testmd] [data-act=folder]")'),false)
        await click('.app-storage [data-pool=testmd] summary')
        await shot('sync')
      }
      lastState = stage
      if (ar && ar.degraded===0 && ar.sync==='idle' && r.volumes?.[0]?.mounted) break
      assert(Date.now()<end,'RAID synchronization or mount timed out')
      await wait(4000)
    }
    assert.equal(r.arrays.length,1)
    assert.equal(r.volumes.length,1)
    await show('.app-storage [data-pool=testmd] [data-act=folder]')
    console.log('OK desktop updated automatically after the array became available')
    const a = r.arrays[0], vol = r.volumes[0]
    assert(vol.name==='testmd' && vol.fsid && vol.uuid && vol.uuid===a.uuid)
    assert(r.members.testmd.length===2 && r.members.testmd.every(d=>d.state==='matched'))
    if (!reboot) {
      fsid=vol.fsid
      mdid=vol.uuid
    }
    assert(vol.fsid===fsid && vol.uuid===mdid)
    console.log('OK same array and filesystem, both members matched')
    const path = '/testmd/qemu-check.txt'
    if (!reboot) {
      const code = await js(`return fetch('/api/files?path='+encodeURIComponent(arguments[0]),{
        method:'PUT',headers:{'X-ZSLM-NAS':'1','X-CSRF-Token':arguments[1],
        'Content-Type':'application/octet-stream'},body:arguments[2]}).then(r=>r.status)`,path,session.csrf,sample)
      assert([200,201,204].includes(code))
    }
    const content = await js(`return fetch('/api/content?path='+encodeURIComponent(arguments[0]))
      .then(r=>r.ok?r.text():null)`,path)
    assert(content===sample,'file readback mismatch')
    console.log('OK stored bytes match')
    if (!await js('return !!document.querySelector(".app-storage [data-pool=testmd] details[open]")'))
      await click('.app-storage [data-pool=testmd] summary')
    await wait(600)
    await shot(reboot?'after-reboot':'ready')
    console.log(reboot?'OK original administrator, MD and ext4 identities, members, mount and file after reboot':
      'OK RAID healthy, two matched members and file readback')
  })
}

async function boot(reboot) {
  const listener = createServer()
  listener.listen(0,host)
  await once(listener,'listening')
  port = listener.address().port
  if (withVM) {
    const extra = createServer()
    extra.listen(0,host)
    await once(extra,'listening')
    alternate = extra.address().port
    await new Promise(resolve=>extra.close(resolve))
  }
  await new Promise(resolve => listener.close(resolve))
  const env = {...process.env,ZSLMNAS_VM_PORT:String(port),ZSLMNAS_VM_DISPLAY:'none',
    ZSLMNAS_VM_ALT:withVM?String(alternate):'',ZSLMNAS_VM_HTTP:'',
    ZSLMNAS_VM_BUS:entry?'virtio':'nvme',ZSLMNAS_VM_DATA:entry?'0':withVM?'1':'2',
    ZSLMNAS_VM_DATA_BUS:'virtio',ZSLMNAS_VM_DATA_GIB:dataSize,ZSLMNAS_VM_REBOOT:entry?'1':'0',
    ZSLMNAS_VM_FIRMWARE:entry?'bios':'uefi',ZSLMNAS_VM_SSH:'',ZSLMNAS_VM_SFTP:''}
  child = spawn(root+'scripts/qemu.sh',reboot?['boot',vm]:['raw',vm,image],
    {env,stdio:['ignore','ignore','inherit']})
  const exited = once(child,'exit')
  const deadline = Date.now()+360000
  let cert
  while (Date.now()<deadline) {
    assert.equal(process.exitCode || 0,0,'interrupted')
    assert(child.exitCode===null && child.signalCode===null,'QEMU exited before HTTPS')
    await wait(2500)
    if (!existsSync(vm+'/qmp.sock')) continue
    try { cert = await certificate(port) } catch { continue }
    break
  }
  assert(cert,'guest HTTPS start timed out')
  assert.equal(monitor('status'),'running')
  if (reboot) {
    assert.deepEqual(cert,identity,'TLS identity changed')
  } else {
    identity = cert
    blank()
    unlinkSync(image)
  }
  assert.equal(process.exitCode || 0,0,'interrupted')
  await verify(reboot)
  if (!withVM) monitor('powerdown')
  const timeout = setTimeout(()=>child.kill('SIGKILL'),120000)
  try {
    const [code] = await exited
    assert.equal(code,0,'QEMU did not stop cleanly')
  } finally {
    clearTimeout(timeout)
  }
}

const alive = () => child && child.exitCode===null && child.signalCode===null
for (const sig of ['SIGINT','SIGTERM']) {
  process.once(sig,()=>{
    if (alive()) child.kill('SIGTERM')
    process.exitCode=1
  })
}
try {
  assert.equal((await webdriver('/status')).ready,true,'start a dedicated local ChromeDriver')
  prepare()
  assert.equal(process.exitCode || 0,0,'interrupted')
  await boot(false)
  assert.equal(process.exitCode || 0,0,'interrupted')
  if (!entry && !withVM) await boot(true)
} finally {
  if (alive()) {
    child.kill('SIGTERM')
    const timeout = setTimeout(()=>child.kill('SIGKILL'),10000)
    try { await once(child,'exit') } finally { clearTimeout(timeout) }
  }
  rmSync(work,{recursive:true,force:true})
}
