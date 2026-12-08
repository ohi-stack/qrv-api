import {stripeRead} from './payment-entitlements.js';

// Pilot: one approved USD recurring price, card-funded paid invoice, no prorations.
export async function subscriptionSnapshot(row,env=process.env,read=stripeRead,now=Math.floor(Date.now()/1000)){
  const priceId=env['QRV_STRIPE_RENEWAL_PRICE_'+String(row.plan).toUpperCase()];
  if(!/^price_[A-Za-z0-9]+$/.test(priceId||''))return null;
  const s=await read('subscriptions/'+encodeURIComponent(row.subscription_id)+'?expand%5B%5D=latest_invoice.charge');
  const i=s.latest_invoice,c=i?.charge,item=s.items?.data?.[0];
  const start=item?.current_period_start??s.current_period_start,end=item?.current_period_end??s.current_period_end;
  if(s.id!==row.subscription_id||s.customer!==row.customer_id||s.livemode!==true||s.status!=='active'||s.pause_collection||s.items?.has_more!==false||s.items.data.length!==1||item?.price?.id!==priceId||item.quantity!==1||!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start>now||end<=now||end<=start)return null;
  if(!/^in_[A-Za-z0-9]+$/.test(i?.id||'')||i.subscription!==s.id||i.customer!==s.customer||i.livemode!==true||i.status!=='paid'||i.currency!=='usd'||!['subscription_create','subscription_cycle'].includes(i.billing_reason)||!Number.isSafeInteger(i.amount_paid)||i.amount_paid<=0||i.post_payment_credit_notes_amount!==0)return null;
  if(i.lines?.has_more!==false||!Array.isArray(i.lines.data)||!i.lines.data.some(l=>l.type==='subscription'&&l.price?.id===priceId&&l.proration===false&&l.period?.start===start&&l.period?.end===end&&l.amount>0))return null;
  if(c?.object!=='charge'||c.customer!==s.customer||c.currency!=='usd'||c.livemode!==true||c.paid!==true||c.status!=='succeeded'||c.disputed!==false||c.amount_refunded!==0||c.amount_captured<i.amount_paid)return null;
  return {invoiceId:i.id,start,end,amountPaid:i.amount_paid,providerStatus:s.status,cancelAtPeriodEnd:s.cancel_at_period_end===true};
}
export function renewalDecision(row,snapshot,autoRenew){
  if(!snapshot||row.state!=='approved')return 'deny';
  const priorStart=row.period_start==null?null:Number(row.period_start),priorEnd=row.period_end==null?null:Number(row.period_end);
  if(priorStart===null&&priorEnd===null)return 'baseline';
  if(!Number.isSafeInteger(priorStart)||!Number.isSafeInteger(priorEnd))return 'deny';
  if(snapshot.start===priorStart&&snapshot.end===priorEnd)return 'same';
  if(autoRenew&&snapshot.start>=priorEnd&&snapshot.end>priorEnd)return 'renew';
  return 'deny';
}
// Caller must hold the entitlement row lock and commit/rollback this transaction.
export async function reconcileSubscription(client,row,snapshot,autoRenew){
  const action=renewalDecision(row,snapshot,autoRenew);
  if(action==='deny')return null;
  const {invoiceId,start,end,amountPaid}=snapshot;
  if(action==='baseline'||action==='renew'){
    const insert=await client.query('INSERT INTO qr_billing_periods(issuer_id,invoice_id,period_start,period_end,paid_cents,action) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING invoice_id',[row.issuer_id,invoiceId,start,end,amountPaid,action]);
    if(insert.rowCount!==1)return null;
    const r=await client.query(`UPDATE qr_billing_entitlements SET period_start=$2,period_end=$3,period_invoice_id=$4,
      used=CASE WHEN $5='renew' THEN 0 ELSE used END,
      expires_at=CASE WHEN $5='renew' THEN to_timestamp($3) ELSE LEAST(expires_at,to_timestamp($3)) END
      WHERE issuer_id=$1 AND state='approved' RETURNING *`,[row.issuer_id,start,end,invoiceId,action]);
    return r.rows[0]||null;
  }
  return row.period_invoice_id===invoiceId?row:null;
}
