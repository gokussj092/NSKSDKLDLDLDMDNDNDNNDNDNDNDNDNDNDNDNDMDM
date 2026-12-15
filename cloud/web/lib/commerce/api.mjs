import {randomUUID} from 'node:crypto';
import {database,transaction} from './db.mjs';
import {safe,reply,fail,ShopError,authReady,paymentReady,requireOrigin,jsonBody,boundedBody} from './config.mjs';
import {accountAuth,requireAccount} from './auth.mjs';
import {catalog,taxRules,checkout,settle,claim,updateApiAllowedIp,useApiKey,checkApiKey,releaseApiUsage,completeApiUsage} from './orders.mjs';
import {publicProduct,taxQuote,validateProduct} from './catalog.mjs';
import {profile,editProfile} from './profile.mjs';
import {creditBalance} from './credits.mjs';
import {getAccountStreak} from './account-streak.mjs';
import {createGift,disableGift,listGifts,redeemGift} from './gifts.mjs';
import {capturePaypal,paymentEvent} from './providers.mjs';
import {adminSettings,authenticateAdmin,validMutation} from '../c6-admin-auth.mjs';
import {opsStore,serviceMaintenanceEnabled} from '../c6-ops-store.mjs';
import {reserveSlot,releaseSlot} from '../c3-store.mjs';

export const publicCatalog=()=>safe(async()=>{
  const configured=authReady(),rows=configured?await catalog():[
    {version:1,settings:{id:'offline-3',enabled:false,prices:{USD:499},maxDevices:3,days:null,quota:null}},
    {version:1,settings:{id:'api-ip',enabled:false,prices:{},maxDevices:null,days:null,quota:null}},
    {version:1,settings:{id:'analysis-credits',enabled:false,prices:{},bundles:{}}}];
  return reply({authEnabled:configured,products:rows.filter(row=>(row.id||row.settings?.id)!=='offline-3').map(row=>publicProduct(row)),
    live:process.env.SPDECODE_PAYMENTS_LIVE==='true'});
});
export const accountSnapshot=request=>safe(async()=>{
  if(!authReady())return reply({user:null,authEnabled:false});
  const session=await accountAuth().api.getSession({headers:request.headers});
  if(!session)return reply({user:null,authEnabled:true});
  const user=session.user,p=await profile(user.id),db=database();
  const streakRead=getAccountStreak(user.id,{db}).catch(()=>null);
  const [orders,entitlements,credits,passwordAccount,streak]=await Promise.all([
    db.query(`SELECT id,product_id,provider,status,quote,created_at,paid_at,payment_live,product_snapshot->>'term' AS term,product_snapshot->>'days' AS days,product_snapshot->>'credits' AS credits FROM spdecode_shop.orders WHERE account_id=$1 ORDER BY created_at DESC LIMIT 50`,[user.id]),
    db.query(`SELECT id,order_id,product_id,status,token_prefix,allowed_ip,quota,days,expires_at,claimed_at,payment_live FROM spdecode_shop.entitlements WHERE account_id=$1 ORDER BY created_at DESC`,[user.id]),
    streakRead.then(()=>creditBalance(user.id,{db})),
    db.query('SELECT 1 FROM shop_identity WHERE "userId"=$1 AND "providerId"=$2 AND password IS NOT NULL LIMIT 1',[user.id,'credential']),
    // Read the balance after the streak: a newly observed reward is already in the ledger.
    streakRead]);
  const live=process.env.SPDECODE_PAYMENTS_LIVE==='true';
  // Entitlements are only honoured for a verified email, matching
  // requireAccount and the server ads policy; an unverified legacy session
  // must not read as ads-free (or premium) anywhere.
  const emailVerified=user.emailVerified===true;
  const adEntitlements=!emailVerified?[]:entitlements.rows.filter(e=>e.product_id==='ads-free'&&
    e.status==='active'&&e.payment_live===live&&e.expires_at&&
    new Date(e.expires_at).getTime()>Date.now());
  const adsExpiry=adEntitlements.reduce((max,e)=>Math.max(max,new Date(e.expires_at).getTime()),0);
  const googleAvatar=typeof user.image==='string'&&/^https:\/\/lh[3-6]\.googleusercontent\.com\//.test(user.image)?user.image:null;
  return reply({authEnabled:true,live:process.env.SPDECODE_PAYMENTS_LIVE==='true',user:{id:user.id,name:user.name,email:user.email,avatar:p.avatar_data||googleAvatar,googleAvatar,username:p.username,bio:p.bio||'',
    privacyVersion:user.privacyVersion,termsVersion:user.termsVersion,emailVerified,
    hasPassword:passwordAccount.rowCount>0},
    orders:orders.rows,entitlements:entitlements.rows,credits,streak,
    adsFree:{active:adsExpiry>Date.now(),
      expiresAt:adsExpiry?new Date(adsExpiry).toISOString():null}});
});
export const giftRedeemRequest=request=>safe(async()=>{
  requireOrigin(request);
  const session=await requireAccount(request);
  const body=await jsonBody(request,512);
  if(!body||typeof body!=='object'||Array.isArray(body)||
     Object.keys(body).length!==1||typeof body.code!=='string')
    fail('INVALID_REQUEST');
  return reply(await redeemGift(session.user.id,body.code));
});
export const profileMutation=request=>safe(async()=>{
  requireOrigin(request);const session=await requireAccount(request);
  return reply(await editProfile(session.user.id,await jsonBody(request,120000)));
});
/** Password changes are Better Auth credential operations; no passwords in
 * the SP-DECODE profiles table, requests log, or Android preferences.
 * First enrollment requires a recently verified Google OAuth session. */
export const passwordMutation=request=>safe(async()=>{
  requireOrigin(request);
  const body=await jsonBody(request,2048);
  if(!body||typeof body!=='object'||Array.isArray(body)||
    Object.keys(body).some(key=>!['currentPassword','newPassword'].includes(key))||
    typeof body.newPassword!=='string'||
    body.newPassword.length<12||body.newPassword.length>128)
    fail('INVALID_PASSWORD',400);
  const session=await requireAccount(request);
  const db=database();
  const owned=await db.query('SELECT "providerId",password FROM shop_identity WHERE "userId"=$1 AND "providerId" IN ($2,$3)',[session.user.id,'credential','google']);
  const credential=owned.rows.find(row=>row.providerId==='credential'&&!!row.password);
  const google=owned.rows.some(row=>row.providerId==='google');
  const auth=accountAuth();
  if(credential){
    if(typeof body.currentPassword!=='string'||!body.currentPassword||
       body.currentPassword.length>128)fail('CURRENT_PASSWORD_REQUIRED',400);
    try{
      await auth.api.changePassword({body:{currentPassword:body.currentPassword,
        newPassword:body.newPassword,revokeOtherSessions:true},headers:request.headers});
    }catch{fail('CURRENT_PASSWORD_INVALID',403);}
    return reply({passwordEnabled:true,updated:true});
  }
  if(body.currentPassword!==undefined)fail('CURRENT_PASSWORD_UNAVAILABLE',400);
  if(!google)fail('GOOGLE_ACCOUNT_REQUIRED',403);
  // Recheck session freshness only for first-time password enrollment.
  await requireAccount(request,{fresh:true});
  try{
    await auth.api.setPassword({body:{newPassword:body.newPassword},headers:request.headers});
  }catch{fail('PASSWORD_ENROLLMENT_FAILED',409);}
  return reply({passwordEnabled:true,updated:true});
});
export const quoteRequest=request=>safe(async()=>{
  requireOrigin(request);await requireAccount(request);
  const body=await jsonBody(request,2048),row=(await catalog()).find(x=>x.id===body.product);
  if(!row)fail('INVALID_PRODUCT');
  if(body.product==='offline-3')fail('PRODUCT_UNAVAILABLE',409);
  const q=taxQuote(row.settings,body.currency,body.country,body.region||'',await taxRules(),body.term||'base');
  return reply({...q,version:row.version,automaticTax:body.provider==='stripe'&&process.env.STRIPE_AUTOMATIC_TAX==='true'});
});
export const checkoutRequest=request=>safe(async()=>{
  requireOrigin(request);const session=await requireAccount(request);
  return reply(await checkout(session.user.id,await jsonBody(request,4096)));
});
export const claimRequest=request=>safe(async()=>{
  requireOrigin(request);const session=await requireAccount(request,{fresh:true}),body=await jsonBody(request,2048);
  if(!/^[0-9a-f-]{36}$/.test(body.id||'')||typeof body.rotate!=='boolean')fail('INVALID_REQUEST');
  return reply(await claim(session.user.id,body.id,{rotate:body.rotate}));
});
export const apiIpMutation=request=>safe(async()=>{
  requireOrigin(request);
  const session=await requireAccount(request);
  const body=await jsonBody(request,2048);
  if(!body||Object.keys(body).some(k=>!['id','allowedIp'].includes(k)))fail('INVALID_REQUEST');
  return reply(await updateApiAllowedIp(session.user.id,body.id,body.allowedIp));
});
export const captureRequest=request=>safe(async()=>{
  requireOrigin(request);const session=await requireAccount(request),body=await jsonBody(request,2048);
  if(!/^[0-9a-f-]{36}$/.test(body.orderId||''))fail('INVALID_REQUEST');
  const row=(await database().query('SELECT * FROM spdecode_shop.orders WHERE id=$1 AND account_id=$2',[body.orderId,session.user.id])).rows[0];
  if(!row||row.provider!=='paypal')fail('ORDER_NOT_FOUND',404);
  if(row.status!=='pending')return reply({status:row.status});
  await capturePaypal(row);
  // Delivery still waits for the verified, independently re-read webhook.
  return reply({status:'pending'});
});
export const webhookRequest=(request,provider)=>safe(async()=>{
  if(!['stripe','paypal','mercadopago'].includes(provider))fail('NOT_FOUND',404);
  const event=await paymentEvent(provider,request,await boundedBody(request,256*1024));
  return reply(await settle(provider,event));
});
async function admin(request,mutation=false){
  const cfg=adminSettings(),redis=await opsStore();
  const session=await authenticateAdmin(redis,request,cfg);
  if(!session)fail('UNAUTHORIZED',401);
  if(mutation&&!validMutation(request,cfg))fail('CSRF_REJECTED',403);
  return session.sub;
}
export const adminStore=request=>safe(async()=>{
  const actor=await admin(request,request.method==='POST');
  if(request.method==='GET')return reply({products:await catalog(),taxRules:await taxRules(),
    providers:Object.fromEntries(['stripe','paypal','mercadopago'].map(id=>[id,paymentReady(id)])),authEnabled:authReady(),
    live:process.env.SPDECODE_PAYMENTS_LIVE==='true'});
  const body=await jsonBody(request,16*1024),db=database();
  if(body.action==='product'){
    const product=validateProduct(body.product);
    if(!Number.isSafeInteger(body.version))fail('INVALID_VERSION');
    await transaction(async client=>{
      const result=await client.query(`UPDATE spdecode_shop.products SET settings=$2,version=version+1,updated_at=now() WHERE id=$1 AND version=$3 RETURNING id`,
        [product.id,product,body.version]);if(!result.rowCount)fail('PRODUCT_CHANGED',409);
      await client.query('INSERT INTO spdecode_shop.audit(actor_id,action,resource_id) VALUES($1,$2,$3)',[actor,'product_updated',product.id]);
    },db);
  }else if(body.action==='tax-rules'){
    if(!Array.isArray(body.rules)||body.rules.length>100||body.rules.some(r=>
      !/^[A-Z]{2}$/.test(r.country||'')||!/^([A-Z0-9-]{1,12}|\*)$/.test(r.region||'')||r.reviewed!==true||
      !Number.isInteger(r.rateBps)||r.rateBps<0||r.rateBps>3000||typeof r.label!=='string'||r.label.length>48||
      (r.stripeTaxRate!==undefined&&!/^txr_[A-Za-z0-9]+$/.test(r.stripeTaxRate))))fail('INVALID_TAX_RULES');
    if(new Set(body.rules.map(r=>r.country+':'+r.region)).size!==body.rules.length)fail('DUPLICATE_TAX_RULE');
    await transaction(async client=>{
      await client.query("UPDATE spdecode_shop.settings SET value=$1,updated_at=now() WHERE id='tax-rules'",[JSON.stringify(body.rules)]);
      await client.query('INSERT INTO spdecode_shop.audit(actor_id,action,resource_id) VALUES($1,$2,$3)',[actor,'tax_rules_updated','tax-rules']);
    },db);
  }else fail('INVALID_REQUEST');
  return reply({saved:true});
});
export const adminGiftCodes=request=>safe(async()=>{
  const actor=await admin(request,request.method==='POST');
  if(request.method==='GET')return reply(await listGifts());
  const body=await jsonBody(request,2048);
  if(!body||typeof body!=='object'||Array.isArray(body)||
     typeof body.action!=='string')fail('INVALID_REQUEST');
  if(body.action==='create') {
    const {action,...spec}=body;
    return reply(await createGift(spec,actor),201);
  }
  if(body.action==='disable'&&Object.keys(body).length===2)
    return reply(await disableGift(body.id,actor));
  fail('INVALID_REQUEST');
});
export const adminCleanup=request=>safe(async()=>{
  const actor=await admin(request,request.method==='POST'),db=database();
  const settings=async client=>(await client.query(
    "SELECT value FROM spdecode_shop.settings WHERE id='cleanup-policy'")).rows[0]?.value||
    {enabled:false,retentionHours:168,requested:false,lastRunAt:null,lastResult:null};
  if(request.method==='GET')return reply({policy:await settings(),scope:'unused-docker-build-cache',
    minimumAgeHours:168,automaticRequiresVpsTimer:true,qaJobsManagedSeparately:true});
  const body=await jsonBody(request,2048);
  if(!body||typeof body!=='object'||Array.isArray(body)||!['configure','request'].includes(body.action))fail('INVALID_REQUEST');
  if(body.action==='configure'&&
    (typeof body.enabled!=='boolean'||![168,336,720].includes(body.retentionHours)||
     Object.keys(body).some(k=>!['action','enabled','retentionHours'].includes(k))))fail('INVALID_REQUEST');
  if(body.action==='request'&&Object.keys(body).some(k=>k!=='action'))fail('INVALID_REQUEST');
  await transaction(async client=>{
    const row=(await client.query("SELECT value FROM spdecode_shop.settings WHERE id='cleanup-policy' FOR UPDATE")).rows[0];
    if(!row)fail('CLEANUP_NOT_CONFIGURED',503);
    const previous=row.value;
    const value=body.action==='configure'
       ?{...previous,enabled:body.enabled,retentionHours:body.retentionHours}
       :{...previous,requested:true};
    await client.query("UPDATE spdecode_shop.settings SET value=$1,updated_at=now() WHERE id='cleanup-policy'",[JSON.stringify(value)]);
    await client.query('INSERT INTO spdecode_shop.audit(actor_id,action,resource_id) VALUES($1,$2,$3)',
      [actor,body.action==='configure'?'cleanup_policy_updated':'cleanup_requested','cleanup-policy']);
  },db);
  return reply({policy:await settings(),queued:body.action==='request'});
});
export const commercialDecode=request=>safe(async()=>{
  if(process.env.SPDECODE_COMMERCIAL_API_ENABLED!=='true'||process.env.CLOUD_TRUST_PROXY!=='true')fail('SERVICE_UNAVAILABLE',503);
  const auth=request.headers.get('authorization')||'';
  if(!/^Bearer spd_api_[A-Za-z0-9_-]{43}$/.test(auth))fail('UNAUTHORIZED',401);
  await checkApiKey(auth.slice(7),request.headers.get('x-real-ip'));
  const body=await jsonBody(request,12*1024*1024);
  if(!body||Object.keys(body).some(k=>!['format','dataBase64','credentials'].includes(k))||
     typeof body.format!=='string'||! /^[\p{L}\p{N}][\p{L}\p{N}._-]{0,63}$/u.test(body.format)||typeof body.dataBase64!=='string'||
     body.dataBase64.length>Math.ceil(8*1024*1024/3)*4||!/^[A-Za-z0-9+/]+={0,2}$/.test(body.dataBase64)||
     Buffer.from(body.dataBase64,'base64').toString('base64')!==body.dataBase64)fail('INVALID_INPUT');
  const {publicFormats}=await import('../file-format-catalog.mjs');
  const format=publicFormats().find(f=>f.suffix===body.format);if(!format)fail('UNSUPPORTED_FORMAT');
  if(body.credentials!==undefined){
    if(!body.credentials||typeof body.credentials!=='object'||Array.isArray(body.credentials)||
      Object.entries(body.credentials).some(([k,v])=>!format.credentialFields?.includes(k)||typeof v!=='string'||v.length>16384))fail('INVALID_CREDENTIALS');
  }
  const reservation=await useApiKey(auth.slice(7),request.headers.get('x-real-ip'));
  let redis,slot=false;const requestId=randomUUID(),slotKey='shop-'+reservation.id;
  try{
    redis=await opsStore();slot=await reserveSlot(redis,slotKey,requestId);
    if(!slot)fail('SERVICE_BUSY',429);
    if(await serviceMaintenanceEnabled(redis,'files'))fail('SERVICE_MAINTENANCE',503);
    const {fetchWorker}=await import('../c3-gateway.mjs');
    const result=await fetchWorker('file',body,{workerToken:process.env.CLOUD_WORKER_TOKEN});
    if(result.status!==200)await releaseApiUsage(reservation);else await completeApiUsage(reservation);
    result.headers.set('X-SPDecode-Quota-Remaining',String(reservation.remaining));return result;
  }catch(e){await releaseApiUsage(reservation);throw e;}
  finally{if(slot)await releaseSlot(redis,slotKey,requestId).catch(()=>{});}
});
