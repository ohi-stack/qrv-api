import {isIP} from 'node:net';
// Trust only explicitly configured proxy addresses/CIDRs. Never trust arbitrary hop counts.
export function trustedProxies(env=process.env){
  const raw=Object.hasOwn(env,'QRV_TRUSTED_PROXY_CIDRS')?env.QRV_TRUSTED_PROXY_CIDRS:'';
  if(raw==='')return false;
  const entries=String(raw).split(',').map(x=>x.trim());
  if(entries.length>32||entries.some(x=>{const parts=x.split('/'),family=isIP(parts[0]);return !family||parts.length>2||(parts.length===2&&(!/^\d{1,3}$/.test(parts[1])||Number(parts[1])<1||Number(parts[1])>(family===4?32:128)));}))throw new Error('Invalid QRV_TRUSTED_PROXY_CIDRS');
  return entries;
}
