// Public commercial catalog sourced from approved Stripe Payment Links.
const offers=[
  ['pilot','QR-V Verified Certificate Pilot','QRV_STRIPE_LINK_PILOT'],
  ['starter','Starter','QRV_STRIPE_LINK_STARTER'],
  ['professional','Professional','QRV_STRIPE_LINK_PROFESSIONAL']
];
export async function loadBillingCatalog(env=process.env,request=fetch){
  if(env.QRV_BILLING_ENABLED!=='true')return {ok:false,offers:[]};
  const key=env.QRV_STRIPE_READ_KEY||'';
  if(!/^(rk|sk)_live_/.test(key))return {ok:false,offers:[]};
  async function get(path){
    const r=await request('https://api.stripe.com/v1/'+path,{headers:{authorization:'Bearer '+key,accept:'application/json'},redirect:'error',signal:AbortSignal.timeout(5000)});
    if(!r.ok)throw new Error('Provider unavailable');
    return r.json();
  }
  const configured=offers.filter(o=>env[o[2]]);
  if(!configured.length)return {ok:false,offers:[]};
  try{
    const entries=await Promise.all(configured.map(async ([id,name,variable])=>{
      const linkId=env[variable];
      if(!/^plink_[A-Za-z0-9]+$/.test(linkId))throw new Error('Invalid payment link ID');
      const [link,items]=await Promise.all([get('payment_links/'+linkId),get('payment_links/'+linkId+'/line_items?limit=10')]);
      const url=new URL(link.url);
      if(link.id!==linkId||link.active!==true||link.livemode!==true||url.origin!=='https://buy.stripe.com'||url.username||url.password||url.pathname.startsWith('/test_')||items.has_more!==false||!Array.isArray(items.data)||!items.data.length)throw new Error('Payment link not approved');
      const charges=items.data.map(item=>{
        const p=item.price,q=item.quantity;
        if(p?.active!==true||p.livemode!==true||p.currency!=='usd'||!Number.isSafeInteger(p.unit_amount)||p.unit_amount<0||!Number.isSafeInteger(q)||q<1||!Number.isSafeInteger(p.unit_amount*q))throw new Error('Unsupported pricing');
        const interval=p.recurring?.interval||null,intervalCount=p.recurring?.interval_count||null;
        if(interval&&(!['day','week','month','year'].includes(interval)||!Number.isSafeInteger(intervalCount)||intervalCount<1))throw new Error('Unsupported billing interval');
        return {amountCents:p.unit_amount*q,interval,intervalCount};
      });
      return {id,name,checkoutUrl:url.href,charges};
    }));
    return {ok:true,offers:entries};
  }catch{return {ok:false,offers:[]};}
}
