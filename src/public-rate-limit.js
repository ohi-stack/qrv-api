import {isIP} from 'node:net';
export function integerSetting(env,key,fallback,min,max){
  if(!Object.hasOwn(env,key))return fallback;
  const raw=env[key];
  if(typeof raw!=='string'||!/^\d+$/.test(raw)||!Number.isSafeInteger(Number(raw))||Number(raw)<min||Number(raw)>max)throw new Error('Invalid '+key);
  return Number(raw);
}
export function clientKey(ip){
  const type=isIP(ip);
  if(type===4)return 'v4:'+ip;
  if(type!==6)return null;
  const canonical=new URL('http://['+ip+']/').hostname.slice(1,-1);
  const halves=canonical.split('::');
  const left=halves[0]?halves[0].split(':'):[],right=halves[1]?halves[1].split(':'):[];
  const words=halves.length===2?[...left,...Array(8-left.length-right.length).fill('0'),...right]:left;
  const numbers=words.map(v=>parseInt(v,16));
  if(numbers.length!==8||numbers.some(v=>!Number.isInteger(v)))return null;
  if(numbers.slice(0,5).every(v=>v===0)&&numbers[5]===65535)return 'v4:'+[(numbers[6]>>8)&255,numbers[6]&255,(numbers[7]>>8)&255,numbers[7]&255].join('.');
  return 'v6:'+numbers.slice(0,4).map(v=>v.toString(16)).join(':')+'/64';
}
export function createCounter({limit,windowMs,maxKeys,clock=()=>performance.now()}){
  for(const [name,value,min,max] of [['limit',limit,1,100000],['windowMs',windowMs,1000,3600000],['maxKeys',maxKeys,1,100000]])if(!Number.isSafeInteger(value)||value<min||value>max)throw new Error('Invalid '+name);
  const entries=new Map();
  let nextSweep=0;
  return {
    check(ip){
      const key=clientKey(ip),now=clock();
      if(!key)return {allowed:false,reason:'invalid',retryAfter:1};
      if(now>=nextSweep||entries.size>=maxKeys){
        // Expiration order is insertion order; refreshed entries move to the end.
        for(const [k,b] of entries){if(b.expires>now)break;entries.delete(k);}
        nextSweep=now+Math.min(windowMs,1000);
      }
      let b=entries.get(key);
      if(b&&b.expires<=now){entries.delete(key);b=null;}
      if(!b){
        if(entries.size>=maxKeys)return {allowed:false,reason:'capacity',retryAfter:Math.max(1,Math.ceil((entries.values().next().value.expires-now)/1000))};
        b={expires:now+windowMs,count:0};entries.set(key,b);
      }
      const allowed=b.count<limit;
      if(allowed)b.count++;
      return {allowed,reason:allowed?'allowed':'limit',retryAfter:Math.max(1,Math.ceil((b.expires-now)/1000))};
    },
    size:()=>entries.size
  };
}
