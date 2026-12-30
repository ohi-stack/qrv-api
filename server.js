import {assertRegistryReady} from './src/registry-schema.js';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import dotenv from 'dotenv';
import pg from 'pg';
import crypto from 'crypto';
import {trustedProxies} from './src/trusted-proxies.js';
import {integerSetting,createCounter} from './src/public-rate-limit.js';
import {readFileSync} from 'node:fs';
import {installTenantRegistry} from './src/tenant-registry.js';
import {loadBillingCatalog} from './src/billing-catalog.js';
import {portalSettings,createCustomerPortal} from './src/customer-billing-portal.js';
import {verifyStripeEvent,paidCheckout,currentPaymentStatus,consumeEntitlement} from './src/payment-entitlements.js';
import {subscriptionSnapshot,renewalDecision,reconcileSubscription} from './src/subscription-lifecycle.js';

dotenv.config();
const { Pool } = pg;

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', trustedProxies());
app.use(helmet());
app.use('/api/v1/billing/webhook',express.raw({type:'application/json',limit:'1mb'}));
app.use(express.json({ limit: '1mb' }));

const PORT = Number(process.env.PORT || 3000);
const VERSION = process.env.APP_VERSION || '2.1.0';
const SERVICE = 'qrv-api';
const DATABASE_URL = process.env.DATABASE_URL || '';
const DATA_BACKEND = process.env.QRV_DATA_BACKEND || 'postgresql';
const PLATFORM_ORIGIN = (process.env.QRV_PLATFORM_ORIGIN || 'https://qrv.network').replace(/\/$/, '');
const WRITE_KEY = process.env.QRV_API_KEY || process.env.QRV_PLATFORM_API_KEY || process.env.REGISTRY_API_KEY || '';
const PUBLIC_RATE_LIMIT = integerSetting(process.env,'PUBLIC_RATE_LIMIT',240,1,100000);
const PUBLIC_RATE_WINDOW_MS = integerSetting(process.env,'PUBLIC_RATE_WINDOW_MS',60000,1000,3600000);
const PUBLIC_RATE_MAX_KEYS = integerSetting(process.env,'PUBLIC_RATE_MAX_KEYS',20000,1,100000);
const STARTED_AT = new Date().toISOString();
const allowedOrigins = new Set((process.env.CORS_ORIGINS || process.env.CORS_ALLOWED_ORIGINS || PLATFORM_ORIGIN).split(',').map(v=>v.trim()).filter(Boolean));

app.use(cors({origin(origin,cb){if(!origin||allowedOrigins.has(origin)) return cb(null,true); return cb(new Error('CORS origin denied'));},methods:['GET','POST','OPTIONS'],allowedHeaders:['content-type','authorization','x-api-key','x-request-id']}));

const pool = DATABASE_URL ? new Pool({connectionString:DATABASE_URL,ssl:process.env.PGSSLMODE==='disable'?false:{rejectUnauthorized:false},max:Number(process.env.DATABASE_POOL_MAX||20),connectionTimeoutMillis:Number(process.env.PG_CONNECTION_TIMEOUT_MS||5000),idleTimeoutMillis:Number(process.env.PG_IDLE_TIMEOUT_MS||10000)}) : null;
if(pool) pool.on('error',e=>console.error('PostgreSQL pool error:',e.message));

const now=()=>new Date().toISOString();
const requestId=req=>String(req.headers['x-request-id']||crypto.randomUUID());
function sendError(res,status,code,message,details){return res.status(status).json({ok:false,service:SERVICE,error:{code,message,...(details?{details}:{})},timestamp:now()});}
function stableStringify(v){if(v===null||typeof v!=='object')return JSON.stringify(v);if(Array.isArray(v))return `[${v.map(stableStringify).join(',')}]`;const keys=Object.keys(v).sort();return `{${keys.map(k=>`${JSON.stringify(k)}:${stableStringify(v[k])}`).join(',')}}`;}
const hashPayload=p=>crypto.createHash('sha256').update(stableStringify(p)).digest('hex');
function typeCode(t){const n=String(t||'GEN').trim().toUpperCase().replace(/[^A-Z0-9]/g,'');return {CERTIFICATE:'CERT',MEMBERSHIP:'ID',IDENTITY:'ID',PRODUCT:'PROD',DOCUMENT:'DOC',PROPERTY:'PROP',ASSET:'ASSET'}[n]||n.slice(0,8)||'GEN';}
const generateQrvid=t=>`QRV-${typeCode(t)}-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
function normalizeVerificationState(row){if(!row)return'NOT_FOUND';const s=String(row.status||'').toLowerCase();if(s==='revoked')return'REVOKED';if(s==='expired')return'EXPIRED';if(row.expiration_date){const d=new Date(`${String(row.expiration_date).slice(0,10)}T23:59:59.999Z`);if(!Number.isNaN(d.getTime())&&d.getTime()<Date.now())return'EXPIRED';}return ['verified','valid','active'].includes(s)?'VERIFIED':'NOT_FOUND';}
function publicRecord(row){const state=normalizeVerificationState(row);return{qrvid:row.qrvid,state,status:state,verified:state==='VERIFIED',recordType:row.record_type,issuer:row.issuer,owner:row.owner||row.recipient_name||null,recipient:row.recipient_name||row.owner||null,title:row.certificate_title||null,issueDate:row.issue_date||null,expirationDate:row.expiration_date||null,hash:row.hash,createdAt:row.created_at,updatedAt:row.updated_at,canonicalUrl:`${PLATFORM_ORIGIN}/verify/${encodeURIComponent(row.qrvid)}`,integrity:{hashAlgorithm:'SHA-256',hashPresent:Boolean(row.hash),signatureValid:null,note:'Ed25519 issuer signature validation is not yet enabled.'}};}
function requireDatabase(_req,res,next){if(!pool)return sendError(res,503,'DATABASE_NOT_CONFIGURED','DATABASE_URL is required for this operation');next();}
function requireWriteAuth(req,res,next){if(!WRITE_KEY)return sendError(res,503,'WRITE_AUTH_NOT_CONFIGURED','QRV_API_KEY must be configured before protected operations are enabled');const auth=String(req.headers.authorization||'');const token=auth.startsWith('Bearer ')?auth.slice(7):String(req.headers['x-api-key']||'');const a=Buffer.from(WRITE_KEY),b=Buffer.from(token);if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return sendError(res,401,'UNAUTHORIZED','Valid API authorization is required');next();}
const publicCounter=createCounter({limit:PUBLIC_RATE_LIMIT,windowMs:PUBLIC_RATE_WINDOW_MS,maxKeys:PUBLIC_RATE_MAX_KEYS});
function publicRateLimit(req,res,next){
  const decision=publicCounter.check(req.ip);
  if(decision.allowed)return next();
  res.set('Retry-After',String(decision.retryAfter)).set('Cache-Control','no-store');
  return sendError(res,decision.reason==='capacity'?503:429,decision.reason==='capacity'?'RATE_LIMIT_CAPACITY':'RATE_LIMITED','Request limit reached; retry later');
}
async function audit(client,qrvid,eventType,metadata={}){try{await client.query('INSERT INTO qr_audit_log (qrvid, event_type, metadata) VALUES ($1,$2,$3)',[qrvid,eventType,metadata]);}catch(e){console.error('Audit write failed:',e.message);}}
async function findRecord(qrvid){const r=await pool.query(`SELECT o.*,c.recipient_name,c.certificate_title,c.issue_date,c.expiration_date FROM qr_objects o LEFT JOIN qr_certificates c ON c.qrvid=o.qrvid WHERE o.qrvid=$1 LIMIT 1`,[qrvid]);return r.rows[0]||null;}

app.get('/',(_req,res)=>res.json({ok:true,service:SERVICE,version:VERSION,architecture:'two-node-consolidated',platform:PLATFORM_ORIGIN,role:'canonical-api-and-registry-node',dataBackend:DATA_BACKEND}));
// Public, read-only integration contract; no credentials or deployment configuration.
const integrationSpec=JSON.parse(readFileSync(new URL('./docs/openapi.json',import.meta.url),'utf8'));
app.get('/openapi.json',(_req,res)=>res.set('Cache-Control','public, max-age=300').json(integrationSpec));
app.get('/healthz',(_req,res)=>res.json({ok:true,status:'ok',service:SERVICE,version:VERSION,timestamp:now()}));
app.get('/health',(_req,res)=>res.json({ok:true,status:'ok',service:SERVICE,version:VERSION,timestamp:now()}));
app.get('/version',(_req,res)=>res.json({ok:true,service:SERVICE,version:VERSION,startedAt:STARTED_AT,architecture:'two-node-consolidated',dataBackend:DATA_BACKEND,ed25519:'not-enabled'}));
async function readiness(_req,res){if(!pool)return res.status(503).json({ok:false,ready:false,service:SERVICE,dataBackend:DATA_BACKEND,database:'not_configured',timestamp:now()});try{await assertRegistryReady(pool);return res.json({ok:true,ready:true,service:SERVICE,dataBackend:DATA_BACKEND,database:'connected',timestamp:now()});}catch(e){return res.status(503).json({ok:false,ready:false,service:SERVICE,dataBackend:DATA_BACKEND,database:'error',timestamp:now()});}}
app.get('/readyz',readiness);app.get('/ready',readiness);
const BILLING_ENFORCED=process.env.QRV_ENTITLEMENTS_REQUIRED==='true';
const SUBSCRIPTION_RENEWAL=process.env.QRV_SUBSCRIPTION_RENEWAL_ENABLED==='true';
const BILLING_ISSUER_ID=process.env.QRV_PLATFORM_ISSUER_ID||'';
const BILLING_ISSUER_NAME=process.env.QRV_PLATFORM_ISSUER_NAME||'';
const BILLING_OPERATOR_KEY=process.env.QRV_BILLING_OPERATOR_KEY||'';
const BILLING_READ_KEY=process.env.QRV_ADMIN_READ_KEY||'';
function billingKey(expected,other){
  return (req,res,next)=>{
    res.set('Cache-Control','no-store');
    if(expected.length<32||expected===WRITE_KEY||expected===other)return sendError(res,503,'BILLING_AUTH_DISABLED','Billing authorization unavailable');
    const token=Buffer.from(String(req.get('authorization')||'').replace(/^Bearer /,''));
    const key=Buffer.from(expected);
    if(!String(req.get('authorization')||'').startsWith('Bearer ')||token.length!==key.length||!crypto.timingSafeEqual(token,key))return sendError(res,401,'UNAUTHORIZED','Billing authorization required');
    next();
  };
}
const billingOperator=billingKey(BILLING_OPERATOR_KEY,BILLING_READ_KEY);
const billingRead=billingKey(BILLING_READ_KEY,BILLING_OPERATOR_KEY);
app.post('/api/v1/billing/webhook',async(req,res)=>{
  res.set('Cache-Control','no-store');
  const secret=process.env.QRV_STRIPE_WEBHOOK_SECRET||'';
  if(process.env.QRV_BILLING_ENABLED!=='true'||!pool||!secret.startsWith('whsec_'))return sendError(res,503,'WEBHOOK_DISABLED','Payment ingestion unavailable');
  let event;try{event=verifyStripeEvent(req.body,req.get('stripe-signature'),secret);}catch{return sendError(res,400,'INVALID_WEBHOOK','Invalid payment event');}
  const checkout=paidCheckout(event);
  let client;
  try{
    client=await pool.connect();await client.query('BEGIN');
    const inserted=await client.query('INSERT INTO qr_billing_events(event_id,event_type,provider_created) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING event_id',[event.id,event.type,event.created]);
    if(inserted.rowCount&&checkout)await client.query(`INSERT INTO qr_billing_checkouts(session_id,customer_id,payment_link_id,plan,mode,subscription_id,payment_intent_id,amount_cents) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,[checkout.sessionId,checkout.customer,checkout.link,checkout.plan,checkout.mode,checkout.subscription,checkout.paymentIntent,checkout.amount]);
    await client.query('COMMIT');return res.json({ok:true,duplicate:!inserted.rowCount});
  }catch{if(client)await client.query('ROLLBACK').catch(()=>{});return sendError(res,503,'WEBHOOK_PERSIST_FAILED','Payment event not persisted');}finally{client?.release();}
});
app.get('/api/v1/billing/operator/onboarding',billingOperator,requireDatabase,async(_req,res)=>{
  try{const r=await pool.query(`SELECT c.session_id,c.plan,c.mode,c.amount_cents,c.received_at,e.issuer_id,e.state,e.record_limit,e.used,e.expires_at FROM qr_billing_checkouts c LEFT JOIN qr_billing_entitlements e USING(session_id) ORDER BY c.received_at DESC LIMIT 100`);return res.json({ok:true,onboarding:r.rows});}catch{return sendError(res,503,'BILLING_UNAVAILABLE','Onboarding unavailable');}
});
app.post('/api/v1/billing/operator/approve',billingOperator,requireDatabase,async(req,res)=>{
  const {issuerId,sessionId,recordLimit,expiresAt}=req.body||{};
  const expiry=Date.parse(expiresAt);
  if(!issuerId||issuerId!==BILLING_ISSUER_ID||!BILLING_ISSUER_NAME||typeof sessionId!=='string'||!/^cs_live_[A-Za-z0-9_]+$/.test(sessionId)||!Number.isInteger(recordLimit)||recordLimit<1||recordLimit>1000000||!Number.isFinite(expiry)||expiry<=Date.now()||expiry>Date.now()+31*86400000)return sendError(res,422,'INVALID_APPROVAL','Configured issuer, paid session, explicit limit and expiry within 31 days required');
  let client;
  try{
    const checkout=(await pool.query('SELECT * FROM qr_billing_checkouts WHERE session_id=$1',[sessionId])).rows[0];
    if(!checkout||!await currentPaymentStatus(checkout))return sendError(res,403,'PAYMENT_NOT_CURRENT','Payment eligibility not established');
    client=await pool.connect();await client.query('BEGIN');
    const r=await client.query(`INSERT INTO qr_billing_entitlements(issuer_id,session_id,state,record_limit,expires_at) SELECT issuer_id,$2,'approved',$3,$4 FROM qr_issuers WHERE issuer_id=$1 AND issuer_name=$5 AND status='active' ON CONFLICT DO NOTHING RETURNING issuer_id`,[issuerId,sessionId,recordLimit,new Date(expiry),BILLING_ISSUER_NAME]);
    if(!r.rowCount){await client.query('ROLLBACK');return sendError(res,409,'APPROVAL_CONFLICT','Issuer missing, already entitled, or payment already assigned');}
    await client.query('INSERT INTO qr_billing_operator_log(issuer_id,action,request_id) VALUES($1,$2,$3)',[issuerId,'APPROVE',requestId(req)]);
    await client.query('COMMIT');return res.status(201).json({ok:true,issuerId,state:'approved'});
  }catch{if(client)await client.query('ROLLBACK').catch(()=>{});return sendError(res,503,'APPROVAL_UNAVAILABLE','Approval unavailable');}finally{client?.release();}
});
app.post('/api/v1/billing/operator/suspend',billingOperator,requireDatabase,async(req,res)=>{
  let client;try{
    client=await pool.connect();await client.query('BEGIN');
    const r=await client.query("UPDATE qr_billing_entitlements SET state='suspended' WHERE issuer_id=$1 RETURNING issuer_id",[String(req.body?.issuerId||'')]);
    if(!r.rowCount){await client.query('ROLLBACK');return sendError(res,404,'NOT_FOUND','Entitlement not found');}
    await client.query('INSERT INTO qr_billing_operator_log(issuer_id,action,request_id) VALUES($1,$2,$3)',[r.rows[0].issuer_id,'SUSPEND',requestId(req)]);
    await client.query('COMMIT');return res.json({ok:true,state:'suspended'});
  }catch{if(client)await client.query('ROLLBACK').catch(()=>{});return sendError(res,503,'SUSPEND_UNAVAILABLE','Suspension unavailable');}finally{client?.release();}
});
async function issuerEntitlement(req,db=pool,lock=false){
  if(!BILLING_ISSUER_ID||!BILLING_ISSUER_NAME||req.get('x-issuer-id')!==BILLING_ISSUER_ID)return null;
  const r=await db.query(`SELECT e.*,c.mode,c.customer_id,c.subscription_id,c.payment_intent_id,c.amount_cents,c.plan FROM qr_billing_entitlements e JOIN qr_billing_checkouts c USING(session_id) JOIN qr_issuers i ON i.issuer_id=e.issuer_id WHERE e.issuer_id=$1 AND i.issuer_name=$2 AND i.status='active'${lock?' FOR UPDATE OF e':''}`,[BILLING_ISSUER_ID,BILLING_ISSUER_NAME]);
  return r.rows[0]||null;
}
const PORTAL_API_KEY=process.env.QRV_CUSTOMER_PORTAL_API_KEY||'';
function requirePortalAuth(req,res,next){
  res.set('Cache-Control','no-store');
  if(PORTAL_API_KEY.length<32||[WRITE_KEY,BILLING_OPERATOR_KEY,BILLING_READ_KEY].includes(PORTAL_API_KEY)||!portalSettings())return sendError(res,503,'PORTAL_DISABLED','Customer billing portal unavailable');
  const authorization=String(req.get('authorization')||'');
  const token=Buffer.from(authorization.startsWith('Bearer ')?authorization.slice(7):'');
  const expected=Buffer.from(PORTAL_API_KEY);
  if(token.length!==expected.length||!crypto.timingSafeEqual(token,expected))return sendError(res,401,'UNAUTHORIZED','Customer portal authorization required');
  next();
}
app.post('/api/v1/billing/portal/session',requirePortalAuth,requireDatabase,async(req,res)=>{
  res.set('Cache-Control','no-store').set('Referrer-Policy','no-referrer');
  if(!req.body||Array.isArray(req.body)||Object.keys(req.body).length!==0)return sendError(res,422,'INVALID_REQUEST','Customer portal does not accept customer or return URL parameters');
  try{
    const settings=portalSettings();
    if(!BILLING_ISSUER_ID||!BILLING_ISSUER_NAME||req.get('x-issuer-id')!==BILLING_ISSUER_ID)return sendError(res,403,'PORTAL_SCOPE_DENIED','Customer billing access not established');
    // Billing access is separate from issuance eligibility: suspended or expired
    // issuers must still be able to manage invoices and cancel their subscription.
    const result=await pool.query(`SELECT e.issuer_id,e.state,c.customer_id FROM qr_billing_entitlements e JOIN qr_billing_checkouts c USING(session_id) JOIN qr_issuers i ON i.issuer_id=e.issuer_id WHERE e.issuer_id=$1 AND i.issuer_name=$2`,[BILLING_ISSUER_ID,BILLING_ISSUER_NAME]);
    const row=result.rows[0];
    if(!row||row.customer_id!==settings?.customer)return sendError(res,403,'PORTAL_SCOPE_DENIED','Customer billing access not established');
    const url=await createCustomerPortal(row,settings);
    await pool.query('INSERT INTO qr_billing_operator_log(issuer_id,action,request_id) VALUES($1,$2,$3)',[row.issuer_id,'PORTAL_SESSION',requestId(req)]);
    return res.json({ok:true,url});
  }catch{return sendError(res,503,'PORTAL_UNAVAILABLE','Customer billing portal unavailable');}
});
app.get('/api/v1/billing/entitlement',requireWriteAuth,requireDatabase,async(req,res)=>{
  res.set('Cache-Control','no-store');
  try{
    const row=await issuerEntitlement(req);
    if(!row)return sendError(res,404,'NOT_FOUND','Approved entitlement not found');
    const snapshot=SUBSCRIPTION_RENEWAL&&row.mode==='subscription'?await subscriptionSnapshot(row):null;
    const decision=SUBSCRIPTION_RENEWAL&&row.mode==='subscription'?renewalDecision(row,snapshot,true):null;
    const eligible=row.state==='approved'&&(decision==='renew'||(new Date(row.expires_at)>new Date()&&row.used<row.record_limit&&(decision===null?await currentPaymentStatus(row):decision==='baseline'||(decision==='same'&&row.period_invoice_id===snapshot.invoiceId))));
    return res.json({ok:true,enforcementEnabled:BILLING_ENFORCED,eligible,plan:row.plan,state:row.state,recordLimit:row.record_limit,used:row.used,expiresAt:row.expires_at,renewalEnabled:SUBSCRIPTION_RENEWAL,renewalPending:decision==='renew',providerPeriodEnd:snapshot?new Date(snapshot.end*1000).toISOString():null});
  }catch{return sendError(res,503,'BILLING_UNAVAILABLE','Entitlement unavailable');}
});
app.post('/api/v1/billing/operator/reconcile',billingOperator,requireDatabase,async(req,res)=>{
  if(!SUBSCRIPTION_RENEWAL)return sendError(res,503,'RENEWAL_DISABLED','Subscription renewal is disabled');
  if(!BILLING_ISSUER_ID||req.body?.issuerId!==BILLING_ISSUER_ID)return sendError(res,422,'INVALID_ISSUER','Configured issuer required');
  let client;
  try{
    client=await pool.connect();await client.query('BEGIN');
    const r=await client.query(`SELECT e.*,c.mode,c.customer_id,c.subscription_id,c.plan FROM qr_billing_entitlements e JOIN qr_billing_checkouts c USING(session_id) JOIN qr_issuers i ON i.issuer_id=e.issuer_id WHERE e.issuer_id=$1 AND i.issuer_name=$2 AND i.status='active' FOR UPDATE OF e`,[BILLING_ISSUER_ID,BILLING_ISSUER_NAME]);
    const row=r.rows[0];
    if(!row||row.mode!=='subscription'||row.state!=='approved'){await client.query('ROLLBACK');return sendError(res,403,'ENTITLEMENT_REQUIRED','Approved subscription required');}
    const snapshot=await subscriptionSnapshot(row);
    const action=renewalDecision(row,snapshot,true);
    const renewed=await reconcileSubscription(client,row,snapshot,true);
    if(!renewed){await client.query('ROLLBACK');return sendError(res,403,'PAYMENT_NOT_CURRENT','Paid period could not be established');}
    if(action!=='same')await client.query('INSERT INTO qr_billing_operator_log(issuer_id,action,request_id) VALUES($1,$2,$3)',[row.issuer_id,'RECONCILE_'+action.toUpperCase(),requestId(req)]);
    await client.query('COMMIT');return res.json({ok:true,action,recordLimit:renewed.record_limit,used:renewed.used,expiresAt:renewed.expires_at});
  }catch{if(client)await client.query('ROLLBACK').catch(()=>{});return sendError(res,503,'RECONCILE_UNAVAILABLE','Subscription reconciliation unavailable');}finally{client?.release();}
});
app.get('/api/v1/billing/operator/summary',billingRead,requireDatabase,async(_req,res)=>{
  try{
    const r=await pool.query(`SELECT (SELECT COUNT(*) FROM qr_billing_checkouts)::text AS paid_checkouts,(SELECT COALESCE(SUM(amount_cents),0) FROM qr_billing_checkouts)::text AS checkout_gross_cents,(SELECT COUNT(*) FROM qr_billing_checkouts c WHERE NOT EXISTS(SELECT 1 FROM qr_billing_entitlements e WHERE e.session_id=c.session_id))::text AS pending_onboarding,(SELECT COUNT(*) FROM qr_billing_entitlements WHERE state='approved' AND expires_at>NOW())::text AS locally_approved,(SELECT COUNT(*) FROM qr_billing_entitlements WHERE state='suspended')::text AS suspended,(SELECT COUNT(*) FROM qr_billing_periods WHERE action='renew')::text AS reconciled_renewals,(SELECT COALESCE(SUM(paid_cents),0) FROM qr_billing_periods WHERE action='renew')::text AS renewal_gross_cents`);
    return res.json({ok:true,metrics:r.rows[0],note:'Initial checkout and reconciled renewal gross recorded separately; not net revenue, MRR or complete payment history'});
  }catch{return sendError(res,503,'BILLING_UNAVAILABLE','Billing summary unavailable');}
});
app.get('/api/v1/billing/catalog',publicRateLimit,async(_req,res)=>{
  res.set('Cache-Control','no-store');
  const catalog=await loadBillingCatalog();
  return res.status(catalog.ok?200:503).json(catalog);
});
app.get('/api/v1/status',async(_req,res)=>{if(!pool)return res.status(503).json({ok:false,status:'NOT_READY',service:SERVICE,dataBackend:DATA_BACKEND,timestamp:now()});try{await assertRegistryReady(pool);return res.json({ok:true,status:'OPERATIONAL',service:SERVICE,dataBackend:DATA_BACKEND,version:VERSION,timestamp:now()});}catch{return res.status(503).json({ok:false,status:'NOT_READY',service:SERVICE,dataBackend:DATA_BACKEND,timestamp:now()});}});

app.get('/api/v1/verify/:qrvid',publicRateLimit,requireDatabase,async(req,res)=>{const qrvid=String(req.params.qrvid||'').trim().toUpperCase();if(!/^QRV-[A-Z0-9][A-Z0-9-]{2,127}$/.test(qrvid))return sendError(res,422,'INVALID_QRVID','QRVID format is invalid');try{const row=await findRecord(qrvid);if(!row)return res.status(404).json({ok:false,verified:false,state:'NOT_FOUND',status:'NOT_FOUND',qrvid,canonicalUrl:`${PLATFORM_ORIGIN}/verify/${encodeURIComponent(qrvid)}`,timestamp:now()});const record=publicRecord(row);await audit(pool,qrvid,'VERIFY',{state:record.state,requestId:requestId(req)});return res.json({ok:record.state==='VERIFIED',...record,verifiedAt:now()});}catch(e){console.error('Verify failed:',e.message);return sendError(res,500,'VERIFY_FAILED','Verification request failed');}});
app.get('/api/v1/records/:qrvid',publicRateLimit,requireDatabase,async(req,res)=>{const qrvid=String(req.params.qrvid||'').trim().toUpperCase();try{const row=await findRecord(qrvid);if(!row)return res.status(404).json({ok:false,state:'NOT_FOUND',qrvid,timestamp:now()});return res.json({ok:true,record:publicRecord(row),timestamp:now()});}catch{return sendError(res,500,'LOOKUP_FAILED','Registry lookup failed');}});
// Opt-in tenant authorization. Legacy operator mutations cannot access assigned records.
installTenantRegistry(app,{enabled:process.env.QRV_TENANT_AUTH_ENABLED==='true',billingEnforced:BILLING_ENFORCED,pool,sendError,publicRecord,generateQrvid,hashPayload,platformOrigin:PLATFORM_ORIGIN,rateLimit:publicRateLimit});
app.post('/api/v1/records',requireDatabase,requireWriteAuth,async(req,res)=>{const recordType=String(req.body?.recordType||req.body?.type||'').trim().toLowerCase(),issuer=String(req.body?.issuer||'').trim(),owner=String(req.body?.owner||req.body?.recipient||'').trim()||null,title=String(req.body?.title||req.body?.certificateTitle||'').trim()||null,issueDate=req.body?.issueDate||new Date().toISOString().slice(0,10),expirationDate=req.body?.expirationDate||null,metadata=req.body?.metadata&&typeof req.body.metadata==='object'?req.body.metadata:{};if(!recordType||!issuer)return sendError(res,422,'INVALID_REQUEST','recordType and issuer are required');if(recordType==='certificate'&&(!owner||!title))return sendError(res,422,'INVALID_CERTIFICATE','recipient/owner and title are required for certificate records');const qrvid=generateQrvid(recordType),hash=hashPayload({qrvid,recordType,issuer,owner,title,issueDate,expirationDate,metadata}),client=await pool.connect();try{await client.query('BEGIN');if(BILLING_ENFORCED){if(issuer!==BILLING_ISSUER_NAME){await client.query('ROLLBACK');return sendError(res,403,'ISSUER_SCOPE_DENIED','Issuer not authorized');}let entitlement=await issuerEntitlement(req,client,true);let paymentEligible=false;if(entitlement?.state==='approved'){if(SUBSCRIPTION_RENEWAL&&entitlement.mode==='subscription'){const snapshot=await subscriptionSnapshot(entitlement);entitlement=await reconcileSubscription(client,entitlement,snapshot,true);paymentEligible=Boolean(entitlement);}else paymentEligible=await currentPaymentStatus(entitlement);}if(!entitlement||entitlement.state!=='approved'||new Date(entitlement.expires_at)<=new Date()||entitlement.used>=entitlement.record_limit||!paymentEligible||!await consumeEntitlement(client,BILLING_ISSUER_ID,BILLING_ISSUER_NAME)){await client.query('ROLLBACK');return sendError(res,403,'ENTITLEMENT_REQUIRED','Current approved entitlement with remaining capacity required');}}await client.query(`INSERT INTO qr_objects(qrvid,record_type,issuer,owner,hash,status) VALUES($1,$2,$3,$4,$5,'verified')`,[qrvid,recordType,issuer,owner,hash]);await client.query(`INSERT INTO qr_hash_registry(qrvid,hash,algorithm) VALUES($1,$2,'sha256')`,[qrvid,hash]);if(recordType==='certificate')await client.query(`INSERT INTO qr_certificates(qrvid,recipient_name,certificate_title,issuer_name,issue_date,expiration_date,status,metadata) VALUES($1,$2,$3,$4,$5,$6,'verified',$7)`,[qrvid,owner,title,issuer,issueDate,expirationDate,metadata]);await audit(client,qrvid,'CREATE',{issuer,recordType,owner,requestId:requestId(req)});await client.query('COMMIT');const row=await findRecord(qrvid);return res.status(201).json({ok:true,state:'VERIFIED',qrvid,record:publicRecord(row),verifyUrl:`${PLATFORM_ORIGIN}/verify/${encodeURIComponent(qrvid)}`});}catch(e){await client.query('ROLLBACK').catch(()=>{});console.error('Create failed:',e.message);return sendError(res,500,'CREATE_FAILED','Registry record creation failed');}finally{client.release();}});
app.post('/api/v1/records/:qrvid/revoke',requireDatabase,requireWriteAuth,async(req,res)=>{const qrvid=String(req.params.qrvid||'').trim().toUpperCase(),reason=String(req.body?.reason||'').trim()||null,client=await pool.connect();try{await client.query('BEGIN');const r=await client.query(`UPDATE qr_objects SET status='revoked',updated_at=NOW(),revoked_at=NOW(),revocation_reason=$2 WHERE qrvid=$1 AND issuer_id IS NULL RETURNING *`,[qrvid,reason]);if(!r.rows.length){await client.query('ROLLBACK');return res.status(404).json({ok:false,state:'NOT_FOUND',qrvid,timestamp:now()});}await client.query(`UPDATE qr_certificates SET status='revoked',updated_at=NOW() WHERE qrvid=$1`,[qrvid]);await audit(client,qrvid,'REVOKE',{reason,requestId:requestId(req)});await client.query('COMMIT');const row=await findRecord(qrvid);return res.json({ok:true,state:'REVOKED',qrvid,record:publicRecord(row),timestamp:now()});}catch(e){await client.query('ROLLBACK').catch(()=>{});return sendError(res,500,'REVOKE_FAILED','Registry revocation failed');}finally{client.release();}});
app.get('/api/v1/records',requireDatabase,requireWriteAuth,async(req,res)=>{const limit=Math.min(Math.max(Number(req.query.limit||50),1),250);try{const r=await pool.query(`SELECT o.*,c.recipient_name,c.certificate_title,c.issue_date,c.expiration_date FROM qr_objects o LEFT JOIN qr_certificates c ON c.qrvid=o.qrvid WHERE o.issuer_id IS NULL ORDER BY o.created_at DESC LIMIT $1`,[limit]);return res.json({ok:true,records:r.rows.map(publicRecord),count:r.rows.length,timestamp:now()});}catch{return sendError(res,500,'LIST_FAILED','Unable to list registry records');}});
app.get('/api/v1/audit/:qrvid',requireDatabase,requireWriteAuth,async(req,res)=>{const qrvid=String(req.params.qrvid||'').trim().toUpperCase();try{const r=await pool.query('SELECT a.event_type,a.metadata,a.created_at FROM qr_audit_log a JOIN qr_objects o ON o.qrvid=a.qrvid WHERE a.qrvid=$1 AND o.issuer_id IS NULL ORDER BY a.created_at DESC LIMIT 250',[qrvid]);return res.json({ok:true,qrvid,events:r.rows,timestamp:now()});}catch{return sendError(res,500,'AUDIT_FAILED','Unable to load audit history');}});

app.use((err,_req,res,_next)=>{if(err?.message==='CORS origin denied')return sendError(res,403,'CORS_DENIED','Origin is not allowed');console.error('Unhandled API error:',err);return sendError(res,500,'INTERNAL_ERROR','Internal API error');});
app.use((_req,res)=>sendError(res,404,'NOT_FOUND','API route not found'));

const server=app.listen(PORT,()=>console.log(`QR-V API ${VERSION} listening on ${PORT}`));
function shutdown(signal){console.log(`${signal}: shutting down`);server.close(async()=>{if(pool)await pool.end().catch(()=>{});process.exit(0);});setTimeout(()=>process.exit(1),10000).unref();}
process.on('SIGTERM',()=>shutdown('SIGTERM'));process.on('SIGINT',()=>shutdown('SIGINT'));
