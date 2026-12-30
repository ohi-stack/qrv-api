import {postgresConnectionConfig} from '../src/postgres-tls.js';
import dotenv from 'dotenv';
import pg from 'pg';
import {generateCredential,validIssuerId,validRole,tenantAudit} from '../src/issuer-authorization.js';
dotenv.config();
const [action,issuerId,...args]=process.argv.slice(2);
const usage='Actions: create ISSUER_ID NAME | key ISSUER_ID ROLE LABEL DAYS | revoke-key ISSUER_ID KEY_ID | suspend ISSUER_ID | quota ISSUER_ID LIMIT DAYS | suspend-quota ISSUER_ID | assign-legacy ISSUER_ID QRVID';
const integer=(value,min,max)=>typeof value==='string'&&/^\d+$/.test(value)&&Number(value)>=min&&Number(value)<=max?Number(value):null;
const bounded=(v,max)=>typeof v==='string'&&v.trim().length>0&&v.trim().length<=max;
if(!process.env.DATABASE_URL||!validIssuerId(issuerId)||!['create','key','revoke-key','suspend','quota','suspend-quota','assign-legacy'].includes(action)){
 console.error(usage);process.exit(1);
}
const pool=new pg.Pool({...postgresConnectionConfig(process.env.DATABASE_URL),max:1});
let db,output;
try{
 db=await pool.connect();await db.query('BEGIN');
 if(action==='create'){
   if(args.length!==1||!bounded(args[0],255))throw new Error('Invalid issuer name');
   await db.query("INSERT INTO qr_issuers(issuer_id,issuer_name,status) VALUES($1,$2,'active')",[issuerId,args[0].trim()]);
   await tenantAudit(db,issuerId,null,'REGISTER_ISSUER');
 }else{
   const issuer=(await db.query('SELECT issuer_name,status FROM qr_issuers WHERE issuer_id=$1 FOR UPDATE',[issuerId])).rows[0];
   if(!issuer)throw new Error('Unknown issuer');
   if(action==='key'){
     const [role,label,days]=args;const ttl=integer(days,1,365);
     if(args.length!==3||issuer.status!=='active'||!validRole(role)||!bounded(label,120)||!ttl)throw new Error('Invalid key request');
     const k=generateCredential();
     await db.query("INSERT INTO qr_issuer_credentials(key_id,issuer_id,secret_digest,role,label,expires_at) VALUES($1,$2,$3,$4,$5,NOW()+$6::integer*INTERVAL '1 day')",[k.keyId,issuerId,k.secretDigest,role,label.trim(),ttl]);
     await tenantAudit(db,issuerId,k.keyId,'PROVISION_KEY');output=k.token;
   }else if(action==='revoke-key'){
     if(args.length!==1||!(/^[a-f0-9]{32}$/).test(args[0]))throw new Error('Invalid key ID');
     const r=await db.query('UPDATE qr_issuer_credentials SET revoked_at=NOW() WHERE issuer_id=$1 AND key_id=$2 AND revoked_at IS NULL',[issuerId,args[0]]);
     if(r.rowCount!==1)throw new Error('Active key not found');await tenantAudit(db,issuerId,args[0],'REVOKE_KEY');
   }else if(action==='suspend'){
     if(args.length)throw new Error('Unexpected arguments');
     await db.query("UPDATE qr_issuers SET status='suspended',updated_at=NOW() WHERE issuer_id=$1",[issuerId]);
     await tenantAudit(db,issuerId,null,'SUSPEND_ISSUER');
   }else if(action==='quota'){
     const limit=integer(args[0],1,1000000),days=integer(args[1],1,31);
     if(args.length!==2||issuer.status!=='active'||!limit||!days)throw new Error('Invalid pilot quota');
     // No automatic renewal or usage reset. Initial approved quota only.
     const r=await db.query("INSERT INTO qr_issuer_pilot_quotas(issuer_id,record_limit,expires_at) VALUES($1,$2,NOW()+$3::integer*INTERVAL '1 day') ON CONFLICT DO NOTHING",[issuerId,limit,days]);
     if(r.rowCount!==1)throw new Error('Quota already exists; renewal requires reviewed migration');
     await tenantAudit(db,issuerId,null,'APPROVE_PILOT_QUOTA',String(limit));
   }else if(action==='suspend-quota'){
     if(args.length)throw new Error('Unexpected arguments');
     const r=await db.query('UPDATE qr_issuer_pilot_quotas SET suspended_at=NOW(),updated_at=NOW() WHERE issuer_id=$1 AND suspended_at IS NULL',[issuerId]);
     if(r.rowCount!==1)throw new Error('Active quota not found');await tenantAudit(db,issuerId,null,'SUSPEND_PILOT_QUOTA');
   }else if(action==='assign-legacy'){
     const qrvid=args[0];
     if(args.length!==1||issuer.status!=='active'||!/^QRV-[A-Z0-9][A-Z0-9-]{2,115}$/.test(qrvid||'')||process.env.QRV_CONFIRM_LEGACY_PROVENANCE!=='true')throw new Error('Explicit provenance confirmation and valid QRVID required');
     const r=await db.query('UPDATE qr_objects SET issuer_id=$1 WHERE qrvid=$2 AND issuer_id IS NULL AND issuer=$3',[issuerId,qrvid,issuer.issuer_name]);
     if(r.rowCount!==1)throw new Error('Unassigned record with matching issuer name not found');
     await tenantAudit(db,issuerId,null,'ASSIGN_LEGACY_RECORD',qrvid);
   }
 }
 await db.query('COMMIT');
 // Print the secret only once, after commit. Run in a secure local terminal,
 // never in CI, logs, shell capture, or a shared console.
 if(output)console.log(output);else console.log('Issuer operator action committed');
}catch(e){if(db)await db.query('ROLLBACK').catch(()=>{});console.error('Issuer operator action failed: '+(e.code?'database error '+e.code:e.message));process.exitCode=1;}
finally{db?.release();await pool.end();}
