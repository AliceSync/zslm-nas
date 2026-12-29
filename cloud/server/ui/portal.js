'use strict'
const form=document.querySelector('#open')
form.onsubmit=async e=>{
 e.preventDefault()
 const submit=form.querySelector('button'),error=form.querySelector('.error')
 submit.disabled=true;error.textContent=''
 try{
   const access=form.elements.access.value.trim().toLowerCase()
   if(!/^[a-z2-7]{26}$/.test(access))throw Error('请检查访问 ID')
   const r=await fetch('/open',{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json','X-ZSLM-NAS':'1'},body:JSON.stringify({access})})
   const data=await r.json()
   if(!r.ok)throw Error(data.error||'暂时无法访问')
   const dest=new URL(data.url)
   if(dest.protocol!=='https:'||dest.pathname!=='/_relay/enter'||dest.username||dest.password||dest.search||dest.hash)throw Error('无效的设备入口')
   location.assign(dest.href)
 }catch(err){error.textContent=err.message||'无法访问中继服务'}
 finally{submit.disabled=false}
}
