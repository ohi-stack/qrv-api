const modes=new Set(['public','restricted','private']);
export function parsePrivacyLevel(value){return value===undefined?'private':modes.has(value)?value:null;}
// PostgreSQL DATE is a calendar value, not a timestamp. SQL reads cast it to text;
// the fallback preserves the date from pg's local-midnight Date parser.
function calendarDate(value){
 if(value==null)return null;
 if(value instanceof Date){
  if(Number.isNaN(value.getTime()))return null;
  return [String(value.getFullYear()).padStart(4,'0'),String(value.getMonth()+1).padStart(2,'0'),String(value.getDate()).padStart(2,'0')].join('-');
 }
 return String(value).slice(0,10);
}
function normalizeVerificationState(row,now){
 if(!row)return 'NOT_FOUND';
 const s=String(row.status||'').toLowerCase();
 if(s==='revoked')return 'REVOKED';
 if(s==='expired')return 'EXPIRED';
 if(row.expiration_date){
  const date=calendarDate(row.expiration_date);
  const expiry=new Date(date+'T23:59:59.999Z');
  if(!Number.isNaN(expiry.getTime())&&expiry.getTime()<now)return 'EXPIRED';
 }
 return ['verified','valid','active'].includes(s)?'VERIFIED':'NOT_FOUND';
}
export function projectRecord(row,{origin,authorized=false,now=Date.now()}){
 // Unknown or historical privacy is private, never public by default.
 const privacyLevel=parsePrivacyLevel(row.privacy_level)??'private';
 const state=normalizeVerificationState(row,now);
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
  result.issueDate=calendarDate(row.issue_date);result.expirationDate=calendarDate(row.expiration_date);
 }
 return result;
}
