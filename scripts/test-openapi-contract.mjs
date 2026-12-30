import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const spec=JSON.parse(readFileSync(new URL('../docs/openapi.json',import.meta.url),'utf8'));
const source=readFileSync(new URL('../server.js',import.meta.url),'utf8');
const routes=new Set([...source.matchAll(/app\.(get|post)\('([^']+)'/g)].map(m=>m[1].toUpperCase()+' '+m[2]));
for(const [path,methods] of Object.entries(spec.paths)){
  for(const [method,op] of Object.entries(methods)){
    assert.ok(routes.has(method.toUpperCase()+' '+path.replace(/\{([^}]+)\}/g,':$1')),path+' not registered');
    assert.ok(op.operationId&&op.responses&&Array.isArray(op.security));
    if(method==='post'||path==='/api/v1/records'||path.includes('/audit/'))assert.ok(op.security.length>0,'Missing operator authentication: '+path);
  }
}
const published=new Set(Object.entries(spec.paths).flatMap(([p,m])=>Object.keys(m).map(k=>k.toUpperCase()+' '+p.replace(/\{([^}]+)\}/g,':$1'))));
const internal=new Set(spec['x-qrv-private-operations']);
for(const route of routes)if(route.includes(' /api/v1/'))assert.ok(published.has(route)||internal.has(route),'Unclassified API endpoint: '+route);
for(const route of internal){assert.ok(routes.has(route),'Internal route not registered: '+route);assert.ok(!published.has(route),'Private route unexpectedly exposed as developer operation: '+route);}
assert.equal(spec.paths['/api/v1/verify/{qrvid}'].get.security.length,0);
assert.ok(spec.paths['/api/v1/verify/{qrvid}'].get.responses['429']);
assert.equal(spec.servers[0].url,'https://api.qrv.network');
console.log('OpenAPI source route and authorization declaration checks passed');

import {spawn} from 'node:child_process';
import {createServer} from 'node:net';
import {once} from 'node:events';
const probe=createServer();
probe.listen(0,'127.0.0.1');
await once(probe,'listening');
const port=probe.address().port;
await new Promise(resolve=>probe.close(resolve));
const child=spawn(process.execPath,['server.js'],{env:{...process.env,PORT:String(port),DATABASE_URL:'',QRV_API_KEY:'',QRV_PLATFORM_API_KEY:'',REGISTRY_API_KEY:''},stdio:['ignore','ignore','pipe']});
let stderr='';child.stderr.on('data',x=>stderr+=x);
try{
  const base='http://127.0.0.1:'+port;
  let res;
  for(let i=0;i<50;i++){
    if(child.exitCode!==null)throw new Error('API exited: '+stderr);
    try{res=await fetch(base+'/openapi.json');if(res.ok)break;}catch{}
    await new Promise(resolve=>setTimeout(resolve,100));
  }
  assert.equal(res?.status,200);
  assert.match(res.headers.get('content-type'),/application\/json/);
  assert.deepEqual(await res.json(),spec);
  const verification=await fetch(base+'/api/v1/verify/QRV-TEST-CERT-000001');
  assert.equal(verification.status,503);
  const error=await verification.json();
  assert.equal(error.ok,false);
  assert.notEqual(error.state,'VERIFIED');
  console.log('OpenAPI HTTP publication and unavailable verification checks passed');
}finally{
  if(child.exitCode===null){child.kill('SIGTERM');await Promise.race([once(child,'exit'),new Promise(resolve=>setTimeout(resolve,1000))]);}
}
