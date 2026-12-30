import {performance} from 'node:perf_hooks';

export function positiveInt(name, raw, fallback, maximum) {
  const value=raw===undefined ? fallback : raw;
  if ((typeof value!=='number' && (typeof value!=='string' || !/^[1-9]\d*$/.test(value))) ||
      !Number.isSafeInteger(Number(value)) || Number(value)<1 || Number(value)>maximum) {
    throw new Error('Invalid '+name);
  }
  return Number(value);
}

// Bounded, process-local fixed-window counters. Never evict live entries to admit new clients.
export function createCounter(limit, windowMs, capacity, clock=()=>performance.now()) {
  limit=positiveInt('PUBLIC_RATE_LIMIT',limit,240,1_000_000);
  windowMs=positiveInt('PUBLIC_RATE_WINDOW_MS',windowMs,60000,86_400_000);
  capacity=positiveInt('PUBLIC_RATE_MAX_KEYS',capacity,50000,1_000_000);
  const buckets=new Map();
  let nextSweep=0;
  let lastCapacityLog=-Infinity;
  return function consume(key) {
    const now=clock();
    if(now>=nextSweep){
      for(const [id,bucket] of buckets) if(bucket.until<=now) buckets.delete(id);
      nextSweep=now+Math.min(windowMs,1000);
    }
    let bucket=buckets.get(key);
    if(bucket && bucket.until<=now){buckets.delete(key);bucket=undefined;}
    if(!bucket){
      if(buckets.size>=capacity){
        const notify=now-lastCapacityLog>=windowMs;
        if(notify) lastCapacityLog=now;
        return {status:503,retryAfter:Math.max(1,Math.ceil(windowMs/1000)),notify};
      }
      bucket={until:now+windowMs,count:0,reported:false};buckets.set(key,bucket);
    }
    if(bucket.count<=limit) bucket.count++;
    const status=bucket.count>limit?429:200;
    const notify=status===429 && bucket.count===limit+1 && !bucket.reported;
    if(notify) bucket.reported=true;
    return {status,retryAfter:Math.max(1,Math.ceil((bucket.until-now)/1000)),notify};
  };
}

export function createPublicRateLimit(limit, windowMs, capacity, sendError, log=console.warn) {
  const consume=createCounter(limit,windowMs,capacity);
  return (req,res,next)=>{
    // Express derives req.ip from the configured trust policy, not arbitrary client headers.
    const key=req.ip || req.socket?.remoteAddress || 'unknown';
    const result=consume(key);
    if(result.status===200) return next();
    if(result.notify) log(JSON.stringify({event:result.status===429?'rate_limit_exceeded':'rate_limit_capacity',policy:'public-api'}));
    res.setHeader('Retry-After',String(result.retryAfter));
    if(result.status===429) return sendError(res,429,'RATE_LIMITED','Too many verification requests');
    return sendError(res,503,'RATE_LIMIT_CAPACITY','Request capacity temporarily unavailable');
  };
}
