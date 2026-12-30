const modes=new Set(['public','restricted','private']);
export function parsePrivacyLevel(value){return value===undefined?'private':modes.has(value)?value:null;}
function normalizeVerificationState(row){
 if(!row)return 'NOT_FOUND';
 const s=String(row.status||'').toLowerCase();
 if(s==='revoked')return 'REVOKED';
 if(s==='expired')return 'EXPIRED';
 if(row.expiration_date){
  const date=row.expiration_date instanceof Date?row.expiration_date.toISOString().slice(0,10):String(row.expiration_date).slice(0,10);
  const expiry=new Date(date+'T23:59:59.999Z');
  if(!Number.isNaN(expiry.getTime())&&expiry.getTime()<Date.now())return 'EXPIRED';
 }
 return ['verified','valid','active'].includes(s)?'VERIFIED':'NOT_FOUND';
}
export function projectRecord(row,{origin,authorized=false}){
 // Unknown or historical privacy is private, never public by default.
 const privacyLevel=parsePrivacyLevel(row.privacy_level)??'private';
 const state=normalizeVerificationState(row);
 const result={qrvid:row.qrvid,state,status:state,verified:state==='VERIFIED',
   recordType:row.record_type,issuer:row.issuer,privacyLevel,
   canonicalUrl:origin+'/verify/'+encodeURIComponent(row.qrvid),
   integrity:{hashAlgorithm:'SHA-256',hashPresent:Boolean(row.hash),signatureValid:null,
      note:'Ed25519 issuer signature validation is not yet enabled.'}};
 if(authorized||privacyLevel==='public'){
  Object.assign(result,{owner:row.owner||row.recipient_name||null,recipient:row.recipient_name||row.owner||null,
    title:row.certificate_title||null,hash:row.hash,createdAt:row.created_at,updatedAt:row.updated_at});
 }
 if(authorized||privacyLevel!=='private'){
  result.issueDate=row.issue_date||null;result.expirationDate=row.expiration_date||null;
 }
 return result;
}
