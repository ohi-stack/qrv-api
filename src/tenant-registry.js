import {parsePrivacyLevel} from './record-privacy.js';
import {authorizeTenant,credentialToken,consumePilotQuota,tenantAudit} from './issuer-authorization.js';
const format=/^QRV-[A-Z0-9][A-Z0-9-]{2,115}$/;
const normalize=v=>String(v||'').trim().toUpperCase();
const textField=(v,max)=>typeof v==='string'&&v.trim().length>0&&v.trim().length<=max;
const validDate=v=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString().slice(0,10)===v;
export function installTenantRegistry(app,{enabled,billingEnforced,pool,sendError,publicRecord,generateQrvid,hashPayload,platformOrigin,rateLimit}){
  const tenantRateLimit=(req,res,next)=>enabled?rateLimit(req,res,next):next();
  const dispatch=(scope,handler)=>async(req,res,next)=>{
    if(!enabled)return next();
    res.set('Cache-Control','no-store');
    if(!pool)return sendError(res,503,'DATABASE_NOT_CONFIGURED','Registry unavailable');
    let client;
    try{
      client=await pool.connect();await client.query('BEGIN');
      const identity=await authorizeTenant(client,credentialToken(req),scope,{lock:true});
      if(!identity){await client.query('ROLLBACK');return sendError(res,401,'UNAUTHORIZED','Valid issuer credential required');}
      if(!identity.permitted){await client.query('ROLLBACK');return sendError(res,403,'SCOPE_DENIED','Credential role does not permit this operation');}
      // Tenant identity is always derived from the credential, never the request.
      const requested=req.get('x-issuer-id');
      if(requested&&requested!==identity.issuerId){await client.query('ROLLBACK');return sendError(res,403,'ISSUER_SCOPE_DENIED','Issuer scope mismatch');}
      const result=await handler(client,identity,req);
      if(result.error){await client.query('ROLLBACK');return sendError(res,result.status,result.error,result.message);}
      await client.query('COMMIT');return res.status(result.status||200).json(result.body);
    }catch{if(client)await client.query('ROLLBACK').catch(()=>{});return sendError(res,503,'TENANT_OPERATION_UNAVAILABLE','Tenant operation unavailable');}finally{client?.release();}
  };
  const fail=(status,error,message)=>({status,error,message});
  const missing=()=>fail(404,'NOT_FOUND','Record not found');
  const select=`SELECT o.*,c.recipient_name,c.certificate_title,c.issue_date::text AS issue_date,c.expiration_date::text AS expiration_date
    FROM qr_objects o LEFT JOIN qr_certificates c ON c.qrvid=o.qrvid`;
  // Registered before the legacy routes. The public lookup /records/:qrvid remains public.
  app.get('/api/v1/records',tenantRateLimit,dispatch('read',async(db,id,req)=>{
    const raw=String(req.query.limit??'50');if(!/^\d{1,3}$/.test(raw)||Number(raw)<1||Number(raw)>250)return fail(422,'INVALID_REQUEST','limit must be 1–250');
    const r=await db.query(select+' WHERE o.issuer_id=$1 ORDER BY o.created_at DESC LIMIT $2',[id.issuerId,Number(raw)]);
    return {body:{ok:true,records:r.rows.map(publicRecord),count:r.rows.length,timestamp:new Date().toISOString()}};
  }));
  app.post('/api/v1/records',tenantRateLimit,dispatch('issue',async(db,id,req)=>{
    // Never allow a manual quota to bypass active Stripe enforcement.
    if(billingEnforced)return fail(503,'TENANT_BILLING_PENDING','Tenant issuance requires billing migration before billing enforcement can be enabled');
    const b=req.body;if(!b||Array.isArray(b)||typeof b!=='object'||!['certificate','membership','product','document','asset','property'].includes(b.recordType))return fail(422,'INVALID_REQUEST','Supported recordType required');
    if((Object.hasOwn(b,'issuer')&&b.issuer!==id.issuerName)||(Object.hasOwn(b,'issuerId')&&b.issuerId!==id.issuerId))return fail(403,'ISSUER_SCOPE_DENIED','Issuer scope mismatch');
    const privacyLevel=parsePrivacyLevel(b.privacyLevel);if(!privacyLevel)return fail(422,'INVALID_PRIVACY_LEVEL','privacyLevel must be public, restricted or private');
    const owner=b.owner??b.recipient??null,title=b.title??b.certificateTitle??null;
    if((owner!==null&&!textField(owner,255))||(title!==null&&!textField(title,255))||(b.recordType==='certificate'&&(!owner||!title)))return fail(422,'INVALID_REQUEST','Valid certificate owner and title required');
    const issueDate=b.issueDate??new Date().toISOString().slice(0,10),expirationDate=b.expirationDate??null;
    if(!validDate(issueDate)||(expirationDate!==null&&(!validDate(expirationDate)||expirationDate<issueDate)))return fail(422,'INVALID_REQUEST','Invalid record dates');
    const metadata=b.metadata??{};
    if(!metadata||typeof metadata!=='object'||Array.isArray(metadata)||JSON.stringify(metadata).length>16384)return fail(422,'INVALID_REQUEST','Invalid metadata');
    if(!await consumePilotQuota(db,id.issuerId))return fail(403,'ENTITLEMENT_REQUIRED','Approved unexpired tenant pilot quota required');
    const qrvid=generateQrvid(b.recordType),issuer=id.issuerName,recordType=b.recordType;
    const hash=hashPayload({qrvid,recordType,issuer,issuerId:id.issuerId,owner,title,issueDate,expirationDate,metadata,privacyLevel});
    await db.query("INSERT INTO qr_objects(qrvid,record_type,issuer,issuer_id,owner,hash,status,privacy_level) VALUES($1,$2,$3,$4,$5,$6,'verified',$7)",[qrvid,recordType,issuer,id.issuerId,owner,hash,privacyLevel]);
    await db.query("INSERT INTO qr_hash_registry(qrvid,hash,algorithm) VALUES($1,$2,'sha256')",[qrvid,hash]);
    if(recordType==='certificate')await db.query("INSERT INTO qr_certificates(qrvid,recipient_name,certificate_title,issuer_name,issue_date,expiration_date,status,metadata) VALUES($1,$2,$3,$4,$5,$6,'verified',$7)",[qrvid,owner,title,issuer,issueDate,expirationDate,metadata]);
    await db.query("INSERT INTO qr_audit_log(qrvid,event_type,metadata) VALUES($1,'CREATE',$2)",[qrvid,{issuerId:id.issuerId,keyId:id.keyId}]);
    await tenantAudit(db,id.issuerId,id.keyId,'ISSUE',qrvid);
    const row=(await db.query(select+' WHERE o.qrvid=$1 AND o.issuer_id=$2',[qrvid,id.issuerId])).rows[0];
    if(!row)throw new Error('Missing created record');
    const record=publicRecord(row);return {status:201,body:{ok:true,state:record.state,qrvid,record,verifyUrl:platformOrigin+'/verify/'+encodeURIComponent(qrvid)}};
  }));
  app.post('/api/v1/records/:qrvid/revoke',tenantRateLimit,dispatch('revoke',async(db,id,req)=>{
    const qrvid=normalize(req.params.qrvid),reason=req.body?.reason;
    if(!format.test(qrvid)||!textField(reason,500))return fail(422,'INVALID_REQUEST','Valid QRVID and revocation reason required');
    const row=(await db.query('SELECT status FROM qr_objects WHERE qrvid=$1 AND issuer_id=$2 FOR UPDATE',[qrvid,id.issuerId])).rows[0];if(!row)return missing();
    if(row.status!=='revoked'){
      await db.query("UPDATE qr_objects SET status='revoked',updated_at=NOW(),revoked_at=NOW(),revocation_reason=$3 WHERE qrvid=$1 AND issuer_id=$2",[qrvid,id.issuerId,reason]);
      await db.query("UPDATE qr_certificates SET status='revoked',updated_at=NOW() WHERE qrvid=$1",[qrvid]);
      await db.query("INSERT INTO qr_audit_log(qrvid,event_type,metadata) VALUES($1,'REVOKE',$2)",[qrvid,{issuerId:id.issuerId,keyId:id.keyId,reason}]);
      await tenantAudit(db,id.issuerId,id.keyId,'REVOKE',qrvid);
    }
    const result=(await db.query(select+' WHERE o.qrvid=$1 AND o.issuer_id=$2',[qrvid,id.issuerId])).rows[0];
    return {body:{ok:true,state:'REVOKED',qrvid,record:publicRecord(result),timestamp:new Date().toISOString()}};
  }));
  app.get('/api/v1/audit/:qrvid',tenantRateLimit,dispatch('read',async(db,id,req)=>{
    const qrvid=normalize(req.params.qrvid);if(!format.test(qrvid))return fail(422,'INVALID_REQUEST','Invalid QRVID');
    const owned=await db.query('SELECT qrvid FROM qr_objects WHERE qrvid=$1 AND issuer_id=$2',[qrvid,id.issuerId]);if(!owned.rowCount)return missing();
    const r=await db.query('SELECT a.event_type,a.metadata,a.created_at FROM qr_audit_log a JOIN qr_objects o ON o.qrvid=a.qrvid WHERE a.qrvid=$1 AND o.issuer_id=$2 ORDER BY a.created_at DESC LIMIT 250',[qrvid,id.issuerId]);
    return {body:{ok:true,qrvid,events:r.rows,timestamp:new Date().toISOString()}};
  }));
}
