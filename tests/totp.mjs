// Temporary test enrollments only. Never pass the seed to the browser driver URL or logs.
import {createHmac} from 'node:crypto'

export function totp(value){
 if(!/^[A-Z2-7]{32}$/.test(value))throw Error('invalid test seed')
 const bits=[...value].map(c=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('')
 const key=Buffer.from(bits.match(/.{8}/g).map(v=>parseInt(v,2)))
 const buf=Buffer.alloc(8)
 buf.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)))
 const h=createHmac('sha1',key).update(buf).digest()
 return String((h.readUInt32BE(h[19]&15)&0x7fffffff)%1000000).padStart(6,'0')
}
