const RETURN_URL='https://qrv.network/issuer/billing';
const STRIPE_API='https://api.stripe.com/v1/';
const isId=(v,prefix)=>typeof v==='string'&&new RegExp('^'+prefix+'_[A-Za-z0-9]+$').test(v);
export function portalSettings(env=process.env){
  const key=env.QRV_STRIPE_PORTAL_KEY||'',configuration=env.QRV_STRIPE_PORTAL_CONFIGURATION||'',customer=env.QRV_STRIPE_PORTAL_CUSTOMER_ID||'';
  if(env.QRV_CUSTOMER_PORTAL_ENABLED!=='true'||!/^rk_live_[A-Za-z0-9_]+$/.test(key)||key===env.QRV_STRIPE_READ_KEY||!isId(configuration,'bpc')||!isId(customer,'cus'))return null;
  return {key,configuration,customer};
}
export function safePortalUrl(value){
  if(typeof value!=='string')throw new Error('Invalid portal URL');
  const url=new URL(value);
  if(url.origin!=='https://billing.stripe.com'||url.username||url.password||url.hash||!/^\/p\/session(?:\/|$)/.test(url.pathname))throw new Error('Invalid portal URL');
  return url.href;
}
export async function createCustomerPortal(row,settings,request=fetch){
  if(!settings||!row||!['approved','suspended'].includes(row.state)||row.customer_id!==settings.customer)throw new Error('Portal customer not authorized');
  const headers={authorization:'Bearer '+settings.key,accept:'application/json','Stripe-Version':'2024-06-20'};
  async function call(path,options={}){
    const r=await request(STRIPE_API+path,{...options,headers:{...headers,...options.headers},redirect:'error',signal:AbortSignal.timeout(5000)});
    if(!r.ok)throw new Error('Provider unavailable');
    return r.json();
  }
  const config=await call('billing_portal/configurations/'+encodeURIComponent(settings.configuration));
  const f=config.features;
  if(config.id!==settings.configuration||config.object!=='billing_portal.configuration'||config.livemode!==true||config.active!==true||config.login_page?.enabled!==false||f?.invoice_history?.enabled!==true||f.payment_method_update?.enabled!==true||f.subscription_cancel?.enabled!==true||f.subscription_cancel.mode!=='at_period_end'||f.subscription_cancel.proration_behavior!=='none'||f.subscription_update?.enabled!==false||f.customer_update?.enabled!==false)throw new Error('Portal configuration not approved');
  const session=await call('billing_portal/sessions',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({customer:row.customer_id,configuration:settings.configuration,return_url:RETURN_URL})});
  if(session.object!=='billing_portal.session'||session.livemode!==true||!isId(session.id,'bps')||session.customer!==row.customer_id||session.configuration!==settings.configuration||session.return_url!==RETURN_URL)throw new Error('Unexpected portal session');
  return safePortalUrl(session.url);
}
