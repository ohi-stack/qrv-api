import assert from 'node:assert/strict';
import express from 'express';
import {once} from 'node:events';
import {generateCredential,parseCredential,allowed,authorizeTenant} from '../src/issuer-authorization.js';
import {installTenantRegistry} from '../src/tenant-registry.js';

const a=generateCredential(),b=generateCredential(),reader=generateCredential();
assert.equal(parseCredential(a.token).secretDigest,a.secretDigest);
assert.equal(parseCredential('bad'),null);
assert.equal(allowed('reader','issue'),false);
assert.equal(allowed('manager','revoke'),true);
assert.equal(allowed('__proto__','read'),false);
const keys=new Map([[a.keyId,{key_id:a.keyId,issuer_id:'issuer-a',issuer_name:'Issuer A',secret_digest:a.secretDigest,role:'manager'}],[b.keyId,{key_id:b.keyId,issuer_id:'issuer-b',issuer_name:'Issuer B',secret_digest:b.secretDigest,role:'manager'}],[reader.keyId,{key_id:reader.keyId,issuer_id:'issuer-a',issuer_name:'Issuer A',secret_digest:reader.secretDigest,role:'reader'}]]);
const records=[{qrvid:'QRV-CERT-A001',issuer_id:'issuer-a',issuer:'Issuer A',status:'verified'},{qrvid:'QRV-CERT-B001',issuer_id:'issuer-b',issuer:'Issuer B',status:'verified'}];
let quotaCalls=0,mutations=0,releaseCount=0;
const db={release(){releaseCount++;},async query(sql,args=[]){
  if(['BEGIN','COMMIT','ROLLBACK'].includes(sql))return {rows:[],rowCount:0};
  if(sql.includes('FROM qr_issuer_credentials')){
    assert.match(sql,/k.revoked_at IS NULL/);assert.match(sql,/k.expires_at>NOW\(\)/);assert.match(sql,/i.status='active'/);assert.match(sql,/FOR SHARE OF k,i/);
    const row=keys.get(args[0]);return {rows:row?[row]:[],rowCount:row?1:0};
  }
  if(sql.includes('UPDATE qr_issuer_pilot_quotas')){quotaCalls++;return {rows:[],rowCount:0};}
  if(sql.includes('ORDER BY o.created_at DESC LIMIT')){assert.match(sql,/WHERE o.issuer_id=\$1/);const rows=records.filter(x=>x.issuer_id===args[0]);return {rows,rowCount:rows.length};}
  if(sql.startsWith('SELECT status FROM qr_objects')||sql.startsWith('SELECT qrvid FROM qr_objects')){
    assert.match(sql,/WHERE qrvid=\$1 AND issuer_id=\$2/);const rows=records.filter(x=>x.qrvid===args[0]&&x.issuer_id===args[1]);return {rows,rowCount:rows.length};
  }
  if(sql.startsWith('SELECT a.event_type')){assert.match(sql,/o.issuer_id=\$2/);return {rows:[],rowCount:0};}
  if(sql.startsWith('UPDATE ')||sql.startsWith('INSERT ')){mutations++;throw new Error('Unexpected mutation in negative test');}
  throw new Error('Unexpected query: '+sql);
}};
const app=express();app.use(express.json());
installTenantRegistry(app,{enabled:true,billingEnforced:false,pool:{connect:async()=>db},sendError:(res,status,code,message)=>res.status(status).json({ok:false,error:{code,message}}),publicRecord:r=>({qrvid:r.qrvid,issuer:r.issuer}),generateQrvid:()=>{throw new Error('Unexpected creation')},hashPayload:()=>'',platformOrigin:'https://qrv.network',rateLimit:(_q,_r,n)=>n()});
const server=app.listen(0,'127.0.0.1');await once(server,'listening');
try{
  const root='http://127.0.0.1:'+server.address().port;
  const request=(path,token,body,headers={})=>fetch(root+path,{method:body?'POST':'GET',headers:{authorization:'Bearer '+token,...(body?{'content-type':'application/json'}:{}),...headers},...(body?{body:JSON.stringify(body)}:{})});
  const list=await request('/api/v1/records',a.token);assert.equal(list.status,200);assert.deepEqual((await list.json()).records.map(x=>x.qrvid),['QRV-CERT-A001']);
  const listB=await request('/api/v1/records',b.token);assert.deepEqual((await listB.json()).records.map(x=>x.qrvid),['QRV-CERT-B001']);
  assert.equal((await request('/api/v1/records','shared-legacy-key')).status,401);
  assert.equal((await request('/api/v1/records',a.token,undefined,{'x-issuer-id':'issuer-b'})).status,403);
  assert.equal((await request('/api/v1/audit/QRV-CERT-B001',a.token)).status,404);
  assert.equal((await request('/api/v1/audit/QRV-CERT-A001',a.token)).status,200);
  assert.equal((await request('/api/v1/records/QRV-CERT-B001/revoke',a.token,{reason:'test'})).status,404);
  assert.equal((await request('/api/v1/records/QRV-CERT-A001/revoke',reader.token,{reason:'test'})).status,403);
  assert.equal((await request('/api/v1/records',a.token,{recordType:'certificate',issuer:'Issuer B',owner:'Test',title:'Test'})).status,403);
  assert.equal((await request('/api/v1/records',a.token,{recordType:'certificate',owner:'Test',title:'Test'})).status,403);
  assert.equal(quotaCalls,1);assert.equal(mutations,0);
  keys.delete(a.keyId);assert.equal((await request('/api/v1/records',a.token)).status,401);
  assert.ok(releaseCount>0);
}finally{await new Promise(resolve=>server.close(resolve));}
console.log('Tenant authorization and cross-tenant HTTP denial tests passed (mock database)');
