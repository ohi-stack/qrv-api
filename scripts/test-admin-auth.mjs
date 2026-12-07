import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
const port=Number(process.env.QRV_TEST_ADMIN_PORT||39107);
const base='http://127.0.0.1:'+port;
const key='admin-test-key-not-for-production-123456';
const writeKey='write-test-key-not-for-production-123456';
const child=spawn(process.execPath,['server.js'],{env:{...process.env,PORT:String(port),DATABASE_URL:'',QRV_ADMIN_READ_KEY:key,QRV_API_KEY:writeKey},stdio:['ignore','ignore','inherit']});
try {
  let up=false;
  for(let i=0;i<60;i++){
    if(child.exitCode!==null)throw new Error('API exited');
    try{if((await fetch(base+'/healthz')).ok){up=true;break;}}catch{}
    await delay(100);
  }
  assert.ok(up,'API did not start');
  for(const [token,status] of [[null,401],[writeKey,401],['wrong',401],[key,503]]){
    const r=await fetch(base+'/api/v1/admin/summary',{headers:token?{authorization:'Bearer '+token}:{}});
    assert.equal(r.status,status);
    assert.equal(r.headers.get('cache-control'),'no-store');
    const body=await r.json();
    assert.equal(body.ok,false);
    assert.equal(body.metrics,undefined);
  }
  console.log('Administrative read credential isolation and missing database checks passed');
}finally{child.kill('SIGTERM');}
