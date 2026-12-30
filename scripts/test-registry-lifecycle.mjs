import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import {once} from 'node:events';
import {PGlite} from '@electric-sql/pglite';
import {registrySchemaSql,assertRegistryReady} from '../src/registry-schema.js';
import {generateCredential} from '../src/issuer-authorization.js';
import {installTenantRegistry} from '../src/tenant-registry.js';
import {projectRecord} from '../src/record-privacy.js';
const db=new PGlite(), origin='https://qrv.network';
let server;
const localClient={release(){},async query(sql,args=[]){const result=await db.query(sql,args);return {...result,rowCount:result.rows?.length||result.affectedRows||0}}};
try{
 await db.exec(registrySchemaSql);await assertRegistryReady(db);
 const a=generateCredential(),b=generateCredential();
 for(const [id,name,k] of [['issuer-a','Synthetic A',a],['issuer-b','Synthetic B',b]]){
  await db.query('INSERT INTO qr_issuers(issuer_id,issuer_name) VALUES($1,$2)',[id,name]);
  await db.query("INSERT INTO qr_issuer_credentials(key_id,issuer_id,secret_digest,role,label,expires_at) VALUES($1,$2,$3,'manager','Synthetic',NOW()+interval '1 day')",[k.keyId,id,k.secretDigest]);
  await db.query("INSERT INTO qr_issuer_pilot_quotas(issuer_id,record_limit,expires_at) VALUES($1,3,NOW()+interval '1 day')",[id]);
 }
 const app=express();app.use(express.json());let seq=0;
 installTenantRegistry(app,{enabled:true,billingEnforced:false,pool:{connect:async()=>localClient},sendError:(res,status,code,message)=>res.status(status).json({ok:false,error:{code,message}}),publicRecord:row=>projectRecord(row,{origin,authorized:true}),generateQrvid:()=>('QRV-SYNTHETIC-'+String(++seq).padStart(3,'0')),hashPayload:obj=>crypto.createHash('sha256').update(JSON.stringify(obj)).digest('hex'),platformOrigin:origin,rateLimit:(_q,_r,n)=>n()});
 server=app.listen(0,'127.0.0.1');await once(server,'listening');
 const base='http://127.0.0.1:'+server.address().port;
 const request=(path,key,body)=>fetch(base+path,{method:body?'POST':'GET',headers:{authorization:'Bearer '+key.token,...(body?{'content-type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});
 const body={recordType:'certificate',owner:'Synthetic Person',title:'Synthetic Training'};
 const bad=await request('/api/v1/records',a,{...body,privacyLevel:'invalid'});assert.equal(bad.status,422);
 const privateRes=await request('/api/v1/records',a,body);assert.equal(privateRes.status,201);const privateCreated=await privateRes.json();
 assert.equal(privateCreated.record.privacyLevel,'private');assert.equal(privateCreated.record.owner,body.owner);
 const publicRes=await request('/api/v1/records',a,{...body,privacyLevel:'public'});assert.equal(publicRes.status,201);const publicCreated=await publicRes.json();
 const select=async qrvid=>(await db.query('SELECT o.*,c.recipient_name,c.certificate_title,c.issue_date::text AS issue_date,c.expiration_date::text AS expiration_date FROM qr_objects o LEFT JOIN qr_certificates c USING(qrvid) WHERE o.qrvid=$1',[qrvid])).rows[0];
 assert.equal(projectRecord(await select(privateCreated.qrvid),{origin}).owner,undefined);
 assert.equal(projectRecord(await select(publicCreated.qrvid),{origin}).owner,body.owner);
 assert.equal((await request('/api/v1/records/'+privateCreated.qrvid+'/revoke',b,{reason:'denied'})).status,404);
 assert.equal((await request('/api/v1/records/'+privateCreated.qrvid+'/revoke',a,{reason:'synthetic revoke'})).status,200);
 assert.equal(projectRecord(await select(privateCreated.qrvid),{origin}).state,'REVOKED');
 const audit=(await db.query('SELECT event_type from qr_audit_log WHERE qrvid=$1 ORDER BY id',[privateCreated.qrvid])).rows.map(x=>x.event_type);
 assert.deepEqual(audit,['CREATE','REVOKE']);
 const quota=(await db.query("SELECT used FROM qr_issuer_pilot_quotas WHERE issuer_id='issuer-a'")).rows[0];
 assert.equal(quota.used,2);
 assert.equal((await request('/api/v1/records',b)).status,200);
 const other=await (await request('/api/v1/records',b)).json();assert.equal(other.records.length,0);
 console.log('Isolated PostgreSQL tenant lifecycle: issuer-scope HTTP create, default-private and explicit-public persistence, cross-tenant denial, revoke and audit, quota and privacy passed.');
}finally{if(server)await new Promise(resolve=>server.close(resolve));await db.close();}
