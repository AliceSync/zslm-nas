// Runs only inside the opaque frame. The NAS session and provider key
// stay on opposite sides of this channel. Neither is sent in messages.
(()=>{
  'use strict'
  const {port1:port,port2}=new MessageChannel()
  const pending=new Map()
  let serial=0
  port.onmessage=({data})=>{
    if(data?.type==='scheme'){
      document.documentElement.dataset.scheme=data.value==='dark'?'dark':'light'
      return
    }
    const item=pending.get(data?.id)
    if(!item)return
    const {status,body,etag}=data
    if(!Number.isInteger(status)){item.finish(null);return}
    item.finish({status,ok:status>=200&&status<300,headers:new Headers(etag?{ETag:etag}:{}),json:async()=>body})
  }
  function call(path,{method,headers,body,signal}){
    return new Promise((resolve,reject)=>{
      if(signal.aborted||pending.size>=6){reject(Error('请求已停止'));return}
      const id=++serial
      const timeout=()=>{port.postMessage({type:'abort',id});finish(null)}
      const finish=res=>{
        pending.delete(id)
        signal.removeEventListener('abort',timeout)
        if(res)resolve(res)
        else reject(Error('面板未连接'))
      }
      const text=body instanceof Uint8Array?new TextDecoder().decode(body):body
      pending.set(id,{finish})
      signal.addEventListener('abort',timeout,{once:true})
      port.postMessage({type:'request',id,method,path,etag:headers['If-None-Match']||'',body:text||''})
    })
  }
  const send=type=>port.postMessage({type})
  globalThis.nasTask=Object.freeze({call,ready:()=>send('ready'),close:()=>send('close'),fail:()=>send('fail')})
  window.addEventListener('pagehide',()=>{send('detach');port.close()},{once:true})
  parent.postMessage({type:'zslm-autotask',id:'__FRAME_ID__'},'*',[port2])
})()
