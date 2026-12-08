import crypto from 'node:crypto';

export function verifyStripeEvent(raw,header,secret,now=Math.floor(Date.now()/1000)){
  if(!Buffer.isBuffer(raw)||!secret.startsWith('whsec_'))throw new Error('Invalid webhook');
  const fields=String(header||'').split(',').map(v=>v.trim().split('='));
  const times=fields.filter(([k])=>k==='t');
  if(times.length!==1||!/^\d+$/.test(times[0][1]||''))throw new Error('Invalid timestamp');
  const timestamp=Number(times[0][1]);
  if(!Number.isSafeInteger(timestamp)||Math.abs(now-timestamp)>300)throw new Error('Stale timestamp');
  const expected=crypto.createHmac('sha256',secret).update(String(timestamp)+'.').update(raw).digest();
  if(!fields.some(([k,v])=>k==='v1'&&/^[a-f0-9]{64}$/i.test(v||'')&&crypto.timingSafeEqual(expected,Buffer.from(v,'hex'))))throw new Error('Invalid signature');
  const event=JSON.parse(raw.toString('utf8'));
  if(event.livemode!==true||event.account||!/^evt_[A-Za-z0-9]+$/.test(event.id||'')||!Number.isSafeInteger(event.created))throw new Error('Invalid event');
  return event;
}
const id=(value,prefix)=>typeof value==='string'&&new RegExp('^'+prefix+'_[A-Za-z0-9_]+$').test(value)?value:null;
export function paidCheckout(event,env=process.env){
  if(!['checkout.session.completed','checkout.session.async_payment_succeeded'].includes(event.type))return null;
  const s=event.data?.object;
  if(s?.object!=='checkout.session'||s.livemode!==true||s.status!=='complete'||s.payment_status!=='paid'||s.currency!=='usd'||!Number.isSafeInteger(s.amount_total)||s.amount_total<=0)return null;
  const sessionId=id(s.id,'cs'),customer=id(s.customer,'cus'),link=id(s.payment_link,'plink');
  const plans=['PILOT','STARTER','PROFESSIONAL'].filter(p=>link&&env['QRV_STRIPE_LINK_'+p]===link);
  const subscription=id(s.subscription,'sub'),paymentIntent=id(s.payment_intent,'pi');
  if(!sessionId?.startsWith('cs_live_')||!customer||plans.length!==1||!(s.mode==='subscription'&&subscription||s.mode==='payment'&&paymentIntent))return null;
  return {sessionId,customer,link,plan:plans[0].toLowerCase(),mode:s.mode,subscription,paymentIntent,amount:s.amount_total};
}
export async function stripeRead(path,env=process.env,request=fetch){
  const key=env.QRV_STRIPE_READ_KEY||'';
  if(!/^(rk|sk)_live_/.test(key))throw new Error('Provider disabled');
  const response=await request('https://api.stripe.com/v1/'+path,{headers:{authorization:'Bearer '+key,accept:'application/json','Stripe-Version':'2024-06-20'},signal:AbortSignal.timeout(5000),redirect:'error'});
  if(!response.ok)throw new Error('Provider unavailable');
  return response.json();
}
export async function currentPaymentStatus(row,read=stripeRead){
  if(row.mode==='subscription'){
    const s=await read('subscriptions/'+encodeURIComponent(row.subscription_id)+'?expand%5B%5D=latest_invoice');
    if(s.id!==row.subscription_id||s.customer!==row.customer_id||s.livemode!==true)return false;
    return s.status==='active'&&!s.pause_collection&&s.latest_invoice?.status==='paid'&&s.latest_invoice?.amount_paid>0;
  }
  if(row.mode==='payment'){
    const p=await read('payment_intents/'+encodeURIComponent(row.payment_intent_id)+'?expand%5B%5D=latest_charge');
    return p.id===row.payment_intent_id&&p.customer===row.customer_id&&p.livemode===true&&p.status==='succeeded'&&p.currency==='usd'&&p.amount_received>=Number(row.amount_cents)&&p.latest_charge?.paid===true&&p.latest_charge?.disputed===false&&p.latest_charge?.amount_refunded===0;
  }
  return false;
}
export async function consumeEntitlement(client,issuerId,issuerName){
  const r=await client.query(`UPDATE qr_billing_entitlements e SET used=used+1
    FROM qr_billing_checkouts c, qr_issuers i
    WHERE e.session_id=c.session_id AND e.issuer_id=i.issuer_id AND i.status='active'
    AND i.issuer_id=$1 AND i.issuer_name=$2 AND e.state='approved' AND e.expires_at>NOW()
    AND e.used<e.record_limit RETURNING e.issuer_id`,[issuerId,issuerName]);
  return r.rowCount===1;
}
