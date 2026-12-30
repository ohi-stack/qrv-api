import assert from 'node:assert/strict';
import pg from 'pg';
import {projectRecord, parsePrivacyLevel} from '../src/record-privacy.js';
const row={qrvid:'QRV-SYNTHETIC-P001',record_type:'certificate',issuer:'Synthetic Issuer',owner:'Synthetic Subject',recipient_name:'Synthetic Subject',certificate_title:'Private title with subject',hash:'synthetic-digest',status:'verified',issue_date:'2026-01-01',expiration_date:'2099-01-01',created_at:'2026-01-01',updated_at:'2026-01-02'};
const origin='https://qrv.network';
assert.equal(parsePrivacyLevel(undefined),'private');
assert.equal(parsePrivacyLevel('public'),'public');
assert.equal(parsePrivacyLevel('restricted'),'restricted');
for(const invalid of [null,'ADMIN','PUBLIC','invalid',{},[]])assert.equal(parsePrivacyLevel(invalid),null);
for(const level of [undefined,null,'private','nonsense']){
 const view=projectRecord({...row,privacy_level:level},{origin});
 assert.equal(view.state,'VERIFIED');assert.equal(view.privacyLevel,'private');
 for(const k of ['owner','recipient','title','hash','issueDate','expirationDate','createdAt','updatedAt'])assert.equal(Object.hasOwn(view,k),false,k);
 assert.equal(view.integrity.signatureValid,null);
}
const restricted=projectRecord({...row,privacy_level:'restricted'},{origin});
for(const k of ['owner','recipient','title','hash','createdAt','updatedAt'])assert.equal(Object.hasOwn(restricted,k),false,k);
assert.equal(restricted.issueDate,row.issue_date);
const explicitPublic=projectRecord({...row,privacy_level:'public'},{origin});
assert.equal(explicitPublic.owner,row.owner);assert.equal(explicitPublic.hash,row.hash);
const issuer=projectRecord({...row,privacy_level:'private'},{origin,authorized:true});
assert.equal(issuer.owner,row.owner);assert.equal(issuer.title,row.certificate_title);
assert.equal(projectRecord({...row,status:'revoked',privacy_level:'private'},{origin}).state,'REVOKED');
assert.equal(projectRecord({...row,expiration_date:new Date('2000-01-01T00:00:00Z')},{origin}).state,'EXPIRED');
assert.equal(projectRecord({...row,status:'revoked',expiration_date:new Date('2000-01-01T00:00:00Z')},{origin}).state,'REVOKED');
const oldTZ=process.env.TZ;
try{
 process.env.TZ='Pacific/Auckland';
 const date=pg.types.getTypeParser(1082)('2030-01-01');
 assert.equal(projectRecord({...row,expiration_date:date},{origin,now:Date.UTC(2030,0,1,12)}).state,'VERIFIED','PG DATE local-midnight still valid through 2030-01-01 UTC');
 assert.equal(projectRecord({...row,expiration_date:'2030-01-01'},{origin,now:Date.UTC(2030,0,1,12)}).state,'VERIFIED');
 assert.equal(projectRecord({...row,expiration_date:'2030-01-01'},{origin,now:Date.UTC(2030,0,2)}).state,'EXPIRED');
}finally{if(oldTZ===undefined)delete process.env.TZ;else process.env.TZ=oldTZ}
console.log('Privacy projection: unclassified/private/unknown fail closed, restricted metadata limited, explicit public and authorized issuer view preserved, expiry and revocation unchanged.');
