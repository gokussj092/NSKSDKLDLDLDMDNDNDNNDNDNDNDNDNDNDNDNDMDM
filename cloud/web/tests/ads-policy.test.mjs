import test from 'node:test';
import assert from 'node:assert/strict';
import {before,after} from 'node:test';
import {readFile} from 'node:fs/promises';
import {createHash,randomUUID} from 'node:crypto';
import {PGlite} from '@electric-sql/pglite';
import {adsPolicyConfig,decideAds,prepareAds,checkAdsGate,
 withAdsDirective,recordAdsReport,deviceHashOf}
 from '../lib/commerce/ads-policy.mjs';
import {routes,metadata,decodeWork} from '../lib/v2-routes.mjs';

let pg,db;
const accountId=randomUUID();
const claims=(key='device-key-material-0123456789abcdef',versionCode=53)=>
 ({hpke:true,scope:'decode',key,versionCode});
const cfg=(over={})=>Object.freeze({...adsPolicyConfig({
 SPDECODE_ADS_SERVER_POLICY_ENABLED:'true'}),...over});
const authenticate=async token=>{
 if(token==='good-token')return accountId;
 throw Error('SIGN_IN_REQUIRED'); // unverified/invalid: never premium
};
const at=seconds=>new Date(Date.UTC(2026,11,13,12,0,0)+seconds*1000);
const success=()=>new Response(JSON.stringify(
 {status:'success',rawText:'{"ok":true}'}),
 {status:200,headers:{'content-type':'application/json'}});
async function decode(ctx){
 const response=await withAdsDirective(success(),ctx);
 return (await response.json()).ads;
}
async function ctxFor(key,{token=null,now=at(0),config=cfg(),versionCode=53}={}){
 return prepareAds(claims(key,versionCode),token,
  {adsConfig:config,adsDb:db,adsAuthenticate:authenticate,adsNow:now});
}

before(async()=>{
 pg=new PGlite();
 const query=async(sql,params=[])=>{
  const r=await pg.query(sql,params);
  return {rows:r.rows,rowCount:r.rows.length||r.affectedRows||0};
 };
 db={query,connect:async()=>({query,release(){}})};
 await pg.exec(`CREATE SCHEMA spdecode_shop;
  CREATE TABLE spdecode_shop.entitlements(
   account_id text,product_id text,status text,
   payment_live boolean,expires_at timestamptz);`);
 const sql=await readFile(new URL('../sql/018_ads_policy.sql',import.meta.url),'utf8');
 await pg.exec(sql);
});
after(async()=>{await pg?.close();});

test('defaults are suave: shadow mode, debt 10, pause 1 hour',()=>{
 const defaults=adsPolicyConfig({});
 assert.equal(defaults.mode,'shadow'); // measure first, never block
 assert.equal(defaults.enabled,true);
 assert.equal(defaults.minVersionCode,53);
 assert.equal(defaults.graceDecodes,3);
 assert.equal(defaults.pacingSeconds,240);
 assert.equal(defaults.dailyCap,12);
 assert.equal(defaults.missedLimit,10);
 assert.equal(defaults.cooldownSeconds,3600);
 assert.equal(adsPolicyConfig({SPDECODE_ADS_SERVER_POLICY_MODE:'off'}).mode,'off');
 assert.equal(adsPolicyConfig({SPDECODE_ADS_SERVER_POLICY_ENABLED:'false'}).mode,'off');
 assert.equal(adsPolicyConfig({SPDECODE_ADS_SERVER_POLICY_ENABLED:'true'}).mode,'enforce');
 assert.equal(adsPolicyConfig({SPDECODE_ADS_SERVER_POLICY_MODE:'bogus'}).mode,'shadow');
 assert.equal(routes[31],'ads/report');
 assert.equal(metadata.has(31),true); // never spends decode quota
 assert.equal(decodeWork.has(31),false);
});

test('decideAds: premium, grace, cap, pending and pacing win over required',()=>{
 const c=cfg();const now=at(10000);
 const base={premium:false,totalDecodes:10,dayRequired:0,
  lastRequiredAt:null,lastDisplayedAt:null,pendingIssued:false,now};
 assert.deepEqual(decideAds({...base,premium:true},c),
  {required:false,reason:'premium'});
 assert.equal(decideAds({...base,totalDecodes:3},c).reason,'grace');
 assert.equal(decideAds({...base,dayRequired:12},c).reason,'daily_cap');
 assert.equal(decideAds({...base,pendingIssued:true},c).reason,'pending_report');
 assert.equal(decideAds({...base,lastDisplayedAt:at(9900)},c).reason,'pacing');
 assert.deepEqual(decideAds(base,c),{required:true,reason:'decode'});
});

test('off policy and old clients get no context and no directive',async()=>{
 assert.equal(await prepareAds(claims(),null,
  {adsConfig:adsPolicyConfig({SPDECODE_ADS_SERVER_POLICY_MODE:'off'}),
   adsDb:db}),null);
 assert.equal(await ctxFor('old-client-key-0123456789abcdef',
  {versionCode:52}),null);
 const response=await withAdsDirective(success(),null);
 assert.equal((await response.json()).ads,undefined);
 assert.deepEqual(await checkAdsGate(null),{blocked:false});
});

test('grace decodes, then a required token bound to the device digest only',async()=>{
 const key='grace-device-key-0123456789abcdef';
 for(let i=0;i<3;i++){
  const ads=await decode(await ctxFor(key,{now:at(i)}));
  assert.deepEqual([ads.required,ads.reason,ads.token],[false,'grace',null]);
 }
 const ads=await decode(await ctxFor(key,{now:at(10)}));
 assert.equal(ads.required,true);
 assert.match(ads.token,/^[A-Za-z0-9_-]{32,128}$/);
 assert.ok(ads.expiresAt);
 const rows=(await db.query(
  'SELECT * FROM spdecode_shop.ads_tokens WHERE device_hash=$1',
  [deviceHashOf(claims(key))])).rows;
 assert.equal(rows.length,1);
 assert.equal(rows[0].token_digest,
  createHash('sha256').update(ads.token).digest('hex'));
 assert.notEqual(rows[0].token_digest,ads.token);
 // A second decode while the token is pending does not issue another.
 const pending=await decode(await ctxFor(key,{now:at(400)}));
 assert.deepEqual([pending.required,pending.reason],[false,'pending_report']);
 // Displayed counts once; repeats and closed are idempotent.
 const opts={adsConfig:cfg(),adsDb:db,adsAuthenticate:authenticate,adsNow:at(410)};
 assert.deepEqual(await recordAdsReport(claims(key),
  {token:ads.token,event:'displayed'},opts),
  {ok:true,state:'displayed',duplicate:false});
 assert.deepEqual(await recordAdsReport(claims(key),
  {token:ads.token,event:'displayed'},opts),
  {ok:true,state:'displayed',duplicate:true});
 assert.equal((await recordAdsReport(claims(key),
  {token:ads.token,event:'closed'},opts)).state,'closed');
 const state=(await db.query(
  'SELECT * FROM spdecode_shop.ads_state WHERE device_hash=$1',
  [deviceHashOf(claims(key))])).rows[0];
 assert.equal(state.missed,0);
 assert.ok(state.last_displayed_at);
});

test('failures and PASSWORD_REQUIRED never count or get a directive',async()=>{
 const key='failure-device-key-0123456789abcd';
 const ctx=await ctxFor(key,{config:cfg({graceDecodes:0})});
 const failure=new Response(JSON.stringify(
  {status:'error',error:{code:'PASSWORD_REQUIRED'}}),{status:422});
 assert.equal(await withAdsDirective(failure,ctx),failure);
 const empty=new Response(JSON.stringify({status:'success',rawText:'  '}),
  {status:200});
 assert.equal((await (await withAdsDirective(empty,ctx)).json()).ads,undefined);
 const rows=(await db.query(
  'SELECT * FROM spdecode_shop.ads_state WHERE device_hash=$1',
  [deviceHashOf(claims(key))])).rows;
 assert.equal(rows.length,0);
});

test('verified ads-free is exempt; an unverified token is not premium',async()=>{
 await db.query(`INSERT INTO spdecode_shop.entitlements
  VALUES($1,'ads-free','active',false,$2)`,[accountId,at(86400)]);
 const premium=await decode(await ctxFor('premium-device-key-0123456789abcd',
  {token:'good-token',config:cfg({graceDecodes:0})}));
 assert.deepEqual([premium.required,premium.reason],[false,'premium']);
 const unverified=await decode(await ctxFor('unverified-device-key-0123456789',
  {token:'bad-token',config:cfg({graceDecodes:0})}));
 assert.equal(unverified.required,true);
});

test('skipped load_failed never misses; wrong device and bad events reject',async()=>{
 const key='skip-device-key-0123456789abcdef0';
 const config=cfg({graceDecodes:0,pacingSeconds:0});
 const ads=await decode(await ctxFor(key,{config,now:at(0)}));
 const opts={adsConfig:config,adsDb:db,adsAuthenticate:authenticate,adsNow:at(5)};
 assert.equal((await recordAdsReport(claims('other-device-key-0123456789abcde'),
  {token:ads.token,event:'displayed'},opts)).status,404);
 assert.equal((await recordAdsReport(claims(key),
  {token:ads.token,event:'clicked'},opts)).status,400);
 assert.equal((await recordAdsReport(claims(key),
  {token:ads.token,event:'skipped'},opts)).status,400); // reason required
 assert.equal((await recordAdsReport(claims(key),
  {token:ads.token,event:'skipped',reason:'load_failed'},opts)).state,'skipped');
 const gate=await checkAdsGate(await ctxFor(key,{config,now:at(100000)}));
 assert.equal(gate.blocked,false);
});

test('repeated unreported required ads soft-block, then cooldown forgives',async()=>{
 const key='missed-device-key-0123456789abcde';
 const config=cfg({graceDecodes:0,pacingSeconds:0,tokenTtlSeconds:60,
  missedLimit:2,cooldownSeconds:3600});
 const first=await decode(await ctxFor(key,{config,now:at(0)}));
 assert.equal(first.required,true);
 // First expiry: one miss, still allowed, next required token issued.
 assert.equal((await checkAdsGate(
  await ctxFor(key,{config,now:at(61)}))).blocked,false);
 const second=await decode(await ctxFor(key,{config,now:at(61)}));
 assert.equal(second.required,true);
 // Second expiry reaches the limit: AD_REQUIRED-style soft block.
 const gate=await checkAdsGate(await ctxFor(key,{config,now:at(122)}));
 assert.equal(gate.blocked,true);
 assert.equal(gate.reason,'ad_required');
 assert.ok(gate.retryAfterSeconds>0&&gate.retryAfterSeconds<=3600);
 // A late displayed report from the client outbox un-counts the miss.
 const late=await recordAdsReport(claims(key),
  {token:second.token,event:'displayed'},
  {adsConfig:config,adsDb:db,adsAuthenticate:authenticate,adsNow:at(200)});
 assert.equal(late.ok,true);
 assert.equal((await checkAdsGate(
  await ctxFor(key,{config,now:at(201)}))).blocked,false);
});

test('shadow mode measures debt 10 but never blocks; no_fill fulfils',async()=>{
 const key='shadow-device-key-0123456789abcde';
 const config=cfg({mode:'shadow',graceDecodes:0,pacingSeconds:0,
  tokenTtlSeconds:60,missedLimit:2,cooldownSeconds:3600});
 const first=await decode(await ctxFor(key,{config,now:at(0)}));
 assert.equal(first.required,true);
 // No-fill is an honest report: it fulfils, never counts as missed.
 assert.equal((await recordAdsReport(claims(key),
  {token:first.token,event:'skipped',reason:'no_fill'},
  {adsConfig:config,adsDb:db,adsAuthenticate:authenticate,adsNow:at(5)})).state,
  'skipped');
 let gate=await checkAdsGate(await ctxFor(key,{config,now:at(100000)}));
 assert.equal(gate.blocked,false);
 // Two unreported required ads reach the (test) debt limit: shadow
 // reports wouldBlock but the decode gate stays open, no cooldown armed.
 const second=await decode(await ctxFor(key,{config,now:at(100000)}));
 assert.equal(second.required,true);
 await checkAdsGate(await ctxFor(key,{config,now:at(100061)}));
 const third=await decode(await ctxFor(key,{config,now:at(100061)}));
 assert.equal(third.required,true);
 gate=await checkAdsGate(await ctxFor(key,{config,now:at(100122)}));
 assert.deepEqual([gate.blocked,gate.shadow,gate.wouldBlock,
  gate.retryAfterSeconds],[false,true,true,3600]);
 const state=(await db.query(
  'SELECT * FROM spdecode_shop.ads_state WHERE device_hash=$1',
  [deviceHashOf(claims(key))])).rows[0];
 assert.equal(state.blocked_until,null);
 // Same debt in enforce mode does pause for the configured hour.
 const enforced=await checkAdsGate(await ctxFor(key,
  {config:cfg({...config,mode:'enforce'}),now:at(100123)}));
 assert.equal(enforced.blocked,true);
 assert.ok(enforced.retryAfterSeconds>3500&&enforced.retryAfterSeconds<=3600);
});
