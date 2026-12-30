// Every acknowledged slice is bound to the authenticated session and target.
// Only the digest of the already selected prefix needs to cross a reconnect.
import {api,bytes} from './core.js'

export const threshold=16*1024*1024
const hex=v=>[...v].map(n=>n.toString(16).padStart(2,'0')).join('')
const hash=async v=>new Uint8Array(await crypto.subtle.digest('SHA-256',v))
const advance=(prefix,sum)=>{
 const v=new Uint8Array(64)
 v.set(prefix);v.set(sum,32)
 return hash(v)
}
const mismatch=()=>Error('已上传的部分与所选文件不一致。请选回原文件，或先丢弃暂存内容。')

export async function sendChunks(file,path,progress,setAbort,phase,request=api,started=()=>{}){
 if(!globalThis.crypto?.subtle)throw Error('分块上传需要受信任的 HTTPS 或本机浏览器环境')
 const control=new AbortController()
 const signal=control.signal
 setAbort(()=>control.abort())
 // Wait for the handle even when cancelled during creation. With it the
 // caller can discard a late allocation without touching any other job.
 const current=await request('uploads',{action:'begin',path,size:file.size})
 started(current)
 const {id,chunk,size}=current
 if(size!==file.size||current.path!==path||chunk<1||chunk>16*1024*1024||current.offset>size)throw Error('服务端分块参数异常')
 let prefix=new Uint8Array(32),offset=0
 const check=()=>{if(signal.aborted)throw Error('上传已暂停')}
 check()
 if(current.offset){
  while(offset<current.offset){
   check()
   phase('正在核对本地文件 · '+bytes(offset)+' / '+bytes(current.offset))
   const block=await file.slice(offset,offset+chunk).arrayBuffer()
   prefix=await advance(prefix,await hash(block))
   offset+=block.byteLength
   if(block.byteLength!==chunk)throw mismatch()
  }
  progress(offset)
 }
 if(hex(prefix)!==current.prefix)throw mismatch()

 while(offset<size){
  check()
  const block=await file.slice(offset,offset+chunk).arrayBuffer()
  if(block.byteLength!==Math.min(chunk,size-offset))throw Error('本地文件已改变，请重新选择')
  const sum=await hash(block)
  const next=await advance(prefix,sum)
  const headers={'X-Chunk-SHA256':hex(sum),'X-Upload-Prefix':hex(prefix)}
  const target='uploads?id='+encodeURIComponent(id)
  let reply
  for(let attempt=0;attempt<4;attempt++){
   check()
   phase('分块校验 · 第 '+(1+offset/chunk)+' / '+Math.ceil(size/chunk)+' 块')
   try{
    reply=await request(target+'&offset='+offset,block,{method:'PUT',headers,raw:true,signal})
    break
   }catch(err){
    check()
    // An interrupted acknowledgement does not imply a failed write. Always
    // reconcile with the previous known offset before sending another frame.
    if(!(err instanceof TypeError)&&err.status!==409&&!(err.status>=500))throw err
    phase('连接中断，正在核对进度…')
    await new Promise(resolve=>setTimeout(resolve,500*2**attempt))
    check()
    try{
     const saved=await request(target,undefined,{signal})
     if(saved.offset===offset+block.byteLength){reply=saved;break}
     if(saved.offset!==offset||saved.prefix!==hex(prefix))throw mismatch()
    }catch(problem){
     if(!(problem instanceof TypeError))throw problem
    }
   }
  }
  if(!reply)throw Error('未收到分块确认。稍后可以从「待续传」继续。')
  offset+=block.byteLength
  if(reply.id!==id||reply.offset!==offset||reply.prefix!==hex(next))throw mismatch()
  prefix=next
  progress(offset)
  if(offset===size&&!/^[a-f0-9]{64}$/.test(reply.sha256||''))throw Error('请刷新目录，核对目标文件是否已写入')
 }
}
