import crypto from 'node:crypto';
const roles=Object.freeze({reader:['read'],issuer:['read','issue'],revoker:['read','revoke'],manager:['read','issue','revoke']});
export const validIssuerId=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9_-]{2,119}$/.test(value);
export const validRole=role=>typeof role==='string'&&Object.hasOwn(roles,role);
export const allowed=(role,scope)=>validRole(role)&&roles[role].includes(scope);
const digest=secret=>crypto.createHash('sha256').update(secret).digest('hex');
export function generateCredential(){
  const keyId=crypto.randomBytes(16).toString('hex'),secret=crypto.randomBytes(32).toString('base64url');
  return {keyId,token:'qrvk_'+keyId+'.'+secret,secretDigest:digest(secret)};
}
export function parseCredential(token){
  const m=typeof token==='string'&&token.match(/^qrvk_([a-f0-9]{32})\.([A-Za-z0-9_-]{43})$/);
  return m?{keyId:m[1],secretDigest:digest(m[2])}:null;
}
export function credentialToken(req){
  const bearer=req.get('authorization'),key=req.get('x-api-key');
  if(bearer&&key)return null;
  if(bearer)return bearer.startsWith('Bearer ')?bearer.slice(7):null;
  return key||null;
}
export function sameSecret(a,b){
  if(typeof a!=='string'||typeof b!=='string')return false;
  const x=Buffer.from(a),y=Buffer.from(b);
  return x.length===y.length&&crypto.timingSafeEqual(x,y);
}
// Recheck identity, expiry and permissions inside each transaction. Locks prevent
// concurrent issuer suspension/key revocation until the operation commits.
export async function authorizeTenant(db,token,scope,{lock=false}={}){
  const key=parseCredential(token);if(!key)return null;
  const result=await db.query(`SELECT k.key_id,k.issuer_id,k.secret_digest,k.role,i.issuer_name
    FROM qr_issuer_credentials k JOIN qr_issuers i ON i.issuer_id=k.issuer_id
    WHERE k.key_id=$1 AND k.revoked_at IS NULL AND k.expires_at>NOW() AND i.status='active'${lock?' FOR SHARE OF k,i':''}`,[key.keyId]);
  const row=result.rows[0];
  if(!row||!sameSecret(row.secret_digest,key.secretDigest))return null;
  return {keyId:row.key_id,issuerId:row.issuer_id,issuerName:row.issuer_name,role:row.role,permitted:allowed(row.role,scope)};
}
export async function consumePilotQuota(db,issuerId){
  const result=await db.query(`UPDATE qr_issuer_pilot_quotas SET used=used+1,updated_at=NOW()
    WHERE issuer_id=$1 AND suspended_at IS NULL AND expires_at>NOW() AND used<record_limit RETURNING issuer_id`,[issuerId]);
  return result.rowCount===1;
}
export async function tenantAudit(db,issuerId,keyId,action,target=null){
  await db.query('INSERT INTO qr_issuer_authorization_log(issuer_id,key_id,action,target) VALUES($1,$2,$3,$4)',[issuerId,keyId,action,target]);
}
