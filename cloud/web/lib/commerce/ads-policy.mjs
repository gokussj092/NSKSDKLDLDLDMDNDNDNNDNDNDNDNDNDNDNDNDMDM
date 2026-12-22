/**
 * Server-linked ads policy + ads-free entitlement (option 3 + 4, 2026-12-13).
 *
 * The server decides, on every successful free decode, whether the client
 * must show an interstitial, and returns the directive in the decode
 * response: ads:{required,token,expiresAt,reason}. The token is opaque,
 * single-use for counting, bound to the device key hash sha256(claims.key)
 * and (when present) the verified account; only its SHA-256 digest is kept
 * in PostgreSQL (migration 018). The client reports displayed/closed/
 * skipped/failed back over V2 op 31; reports are idempotent.
 *
 * Enforcement is deliberately soft and fail-open:
 *  - Mode SPDECODE_ADS_SERVER_POLICY_MODE=off|shadow|enforce, default
 *    shadow (Pedro 2026-12-13, arranque suave): directives and reports are
 *    measured for 7-14 days but the gate NEVER blocks. Only enforce blocks,
 *    after debt SPDECODE_ADS_MISSED_LIMIT (default 10) unreported required
 *    ads, pausing free decoding SPDECODE_ADS_COOLDOWN_SECONDS (default
 *    3600 = 1 hour). Legacy SPDECODE_ADS_SERVER_POLICY_ENABLED=false forces
 *    off and =true means enforce when no mode is set.
 *  - Only applies to clients at/above SPDECODE_ADS_MIN_VERSION_CODE
 *    (default 53, the first build that understands op 31). Old APKs and
 *    direct V1 callers never see a directive and are never blocked; they
 *    keep the legacy client-side pacing until V1 retires.
 *  - Grace decodes, server pacing and a daily cap mirror the old client
 *    pacing (240s / 12 per day) so enabling this does not increase ad load.
 *  - Only required tokens that expire with NO report at all count as
 *    "missed". Load/display failures and low fill (skipped with a benign
 *    reason) never punish the user. After SPDECODE_ADS_MISSED_LIMIT missed
 *    tokens in a row, further free decodes wait out a cooldown and get an
 *    interpretable AD_REQUIRED error with retryAfterSeconds. A late report
 *    (persistent client outbox) un-counts the miss.
 *  - Verified ads-free (premium) accounts are exempt, decided here from the
 *    entitlements table, never from a client flag. Unverified email is not
 *    premium (requireAccount already enforces verification).
 *  - Any storage/auth outage fails OPEN: the decode is delivered without a
 *    directive and the client falls back to legacy local pacing. Ads
 *    bookkeeping must never discard a valid decode.
 *
 * Honest limit: without server-side verification from the ad network
 * (SSV) or Play Integrity enforcement on the report, a modified client can
 * forge displayed reports. This raises the bar from "patch one boolean in
 * the APK" to "speak the bound V2 protocol and lie consistently", and it
 * makes pacing/caps/grace server-owned; it is not proof an ad rendered.
 */
import {createHash,randomBytes} from 'node:crypto';
import {database,transaction} from './db.mjs';
import {requireAccount} from './auth.mjs';
import {boundRequestClaims} from '../v2-bound-request.mjs';
import {jsonReply} from '../responses.mjs';

const intEnv=(env,name,fallback,min,max)=>{
 const raw=Number(env?.[name]);
 return Number.isSafeInteger(raw)&&raw>=min&&raw<=max?raw:fallback;
};
export function adsPolicyConfig(env=process.env){
 const rawMode=String(env?.SPDECODE_ADS_SERVER_POLICY_MODE||'').toLowerCase();
 const mode=['off','shadow','enforce'].includes(rawMode)?rawMode
  :env?.SPDECODE_ADS_SERVER_POLICY_ENABLED==='false'?'off'
  :env?.SPDECODE_ADS_SERVER_POLICY_ENABLED==='true'?'enforce':'shadow';
 return Object.freeze({
  mode,
  enabled:mode!=='off',
  minVersionCode:intEnv(env,'SPDECODE_ADS_MIN_VERSION_CODE',53,1,2147483647),
  graceDecodes:intEnv(env,'SPDECODE_ADS_GRACE_DECODES',3,0,1000),
  pacingSeconds:intEnv(env,'SPDECODE_ADS_PACING_SECONDS',240,0,86400),
  dailyCap:intEnv(env,'SPDECODE_ADS_DAILY_CAP',12,0,1000),
  tokenTtlSeconds:intEnv(env,'SPDECODE_ADS_TOKEN_TTL_SECONDS',900,60,86400),
  missedLimit:intEnv(env,'SPDECODE_ADS_MISSED_LIMIT',10,1,100),
  cooldownSeconds:intEnv(env,'SPDECODE_ADS_COOLDOWN_SECONDS',3600,60,604800),
  live:env?.SPDECODE_PAYMENTS_LIVE==='true',
 });
}
export const deviceHashOf=claims=>
 createHash('sha256').update(String(claims.key),'utf8').digest('hex');
const tokenDigestOf=token=>
 createHash('sha256').update(String(token),'utf8').digest('hex');

/** Pure decision, exported for tests. state is the row AFTER counting this
 * decode (total_decodes/day_required already include it where noted). */
export function decideAds({premium,totalDecodes,dayRequired,lastRequiredAt,
 lastDisplayedAt,pendingIssued,now},cfg){
 if(premium)return {required:false,reason:'premium'};
 if(totalDecodes<=cfg.graceDecodes)return {required:false,reason:'grace'};
 if(dayRequired>=cfg.dailyCap)return {required:false,reason:'daily_cap'};
 if(pendingIssued)return {required:false,reason:'pending_report'};
 const last=Math.max(lastRequiredAt?new Date(lastRequiredAt).getTime():0,
  lastDisplayedAt?new Date(lastDisplayedAt).getTime():0);
 if(last&&now.getTime()-last<cfg.pacingSeconds*1000)
  return {required:false,reason:'pacing'};
 return {required:true,reason:'decode'};
}

function applies(claims,cfg){
 return cfg.enabled&&claims?.hpke===true&&claims.scope==='decode'&&
  typeof claims.key==='string'&&claims.key.length>=32&&
  Number.isSafeInteger(claims.versionCode)&&claims.versionCode>=cfg.minVersionCode;
}

async function resolveAccountId(token,options){
 if(!token)return null;
 const authenticate=options.adsAuthenticate||options.authenticate||
  (async value=>{
   const session=await requireAccount(
    {headers:new Headers({authorization:'Bearer '+value})});
   return session?.user?.id||null;
  });
 try{
  const result=await authenticate(token);
  // Accept either an account id or a session-like object (test doubles).
  const id=typeof result==='string'?result:result?.user?.id||result?.accountId;
  return typeof id==='string'&&id?id:null;
 }catch{return null;} // Unverified/invalid token: free tier, never premium.
}

export async function isAdsFree(accountId,{db=database(),live=false,now=new Date()}={}){
 if(!accountId)return false;
 const row=(await db.query(
  `SELECT 1 FROM spdecode_shop.entitlements
    WHERE account_id=$1 AND product_id='ads-free' AND status='active'
      AND payment_live=$2 AND expires_at IS NOT NULL
      AND expires_at>$3::timestamptz
    LIMIT 1`,[accountId,live,new Date(now).toISOString()])).rows[0];
 return !!row;
}

/**
 * Prepare the per-request ads context in a decode handler, after the
 * account token has been stripped from the payload. Returns null when the
 * policy does not apply (disabled, old client, V1) or on any outage, in
 * which case the handler behaves exactly as before this change.
 */
export async function prepareAds(claims,accountToken,options={}){
 const cfg=options.adsConfig||adsPolicyConfig(options.env||process.env);
 if(!applies(claims,cfg))return null;
 try{
  const db=options.adsDb||options.db||database();
  const accountId=await resolveAccountId(accountToken,options);
  const premium=await isAdsFree(accountId,{db,live:cfg.live,
   now:options.adsNow?new Date(options.adsNow):new Date()});
  return {cfg,db,deviceHash:deviceHashOf(claims),accountId,premium,
   now:options.adsNow?new Date(options.adsNow):null};
 }catch{return null;}
}

const nowOf=ctx=>ctx.now?new Date(ctx.now):new Date();

async function ensureState(client,ctx,now){
 await client.query(
  `INSERT INTO spdecode_shop.ads_state(device_hash,account_id,day)
   VALUES($1,$2,$3::date) ON CONFLICT(device_hash) DO UPDATE
   SET account_id=COALESCE(EXCLUDED.account_id,spdecode_shop.ads_state.account_id),
       updated_at=now()`,
  [ctx.deviceHash,ctx.accountId,now.toISOString().slice(0,10)]);
 return (await client.query(
  'SELECT * FROM spdecode_shop.ads_state WHERE device_hash=$1 FOR UPDATE',
  [ctx.deviceHash])).rows[0];
}

/** Expire unreported issued tokens; returns how many newly counted missed. */
async function expireTokens(client,ctx,now){
 const expired=await client.query(
  `UPDATE spdecode_shop.ads_tokens SET state='expired',missed_counted=true
    WHERE device_hash=$1 AND state='issued' AND expires_at<=$2
    RETURNING token_digest`,[ctx.deviceHash,now]);
 return expired.rowCount??expired.rows.length;
}

/**
 * Pre-decode gate. Call BEFORE the worker runs so a blocked free decode
 * costs no decoder work. Premium and non-applicable requests pass. On any
 * storage error the gate passes (fail open).
 */
export async function checkAdsGate(ctx){
 if(!ctx||ctx.premium)return {blocked:false};
 const now=nowOf(ctx);
 try{
  return await transaction(async client=>{
   let state=await ensureState(client,ctx,now);
   if(state.blocked_until&&new Date(state.blocked_until)<=now){
    // Cooldown served: forgive the misses. Tokens expiring in the same
    // pass are marked expired but not counted against the fresh start.
    await expireTokens(client,ctx,now);
    await client.query(
     `UPDATE spdecode_shop.ads_state SET missed=0,blocked_until=NULL,
        updated_at=now() WHERE device_hash=$1`,[ctx.deviceHash]);
    return {blocked:false};
   }
   const newlyMissed=await expireTokens(client,ctx,now);
   if(newlyMissed){
    state=(await client.query(
     `UPDATE spdecode_shop.ads_state SET missed=missed+$2,updated_at=now()
       WHERE device_hash=$1 RETURNING *`,[ctx.deviceHash,newlyMissed])).rows[0];
   }
   if(state.missed>=ctx.cfg.missedLimit){
    if(ctx.cfg.mode!=='enforce'){
     // Shadow (default): measure the debt that WOULD pause decoding,
     // never block and never arm a cooldown.
     return {blocked:false,shadow:true,wouldBlock:true,
      missed:state.missed,retryAfterSeconds:ctx.cfg.cooldownSeconds};
    }
    const blockedUntil=state.blocked_until?new Date(state.blocked_until)
     :new Date(now.getTime()+ctx.cfg.cooldownSeconds*1000);
    if(!state.blocked_until)await client.query(
     `UPDATE spdecode_shop.ads_state SET blocked_until=$2,updated_at=now()
       WHERE device_hash=$1`,[ctx.deviceHash,blockedUntil]);
    return {blocked:true,reason:'ad_required',
     retryAfterSeconds:Math.max(1,
      Math.ceil((blockedUntil.getTime()-now.getTime())/1000))};
   }
   return {blocked:false};
  },ctx.db);
 }catch{return {blocked:false};}
}

/**
 * Attach the directive to a successful decode response. Mirrors the streak
 * predicate: only status=success with a non-empty rawText counts, so
 * failures and PASSWORD_REQUIRED/HWID responses never count and never get
 * a directive. Catalog responses (Nur/server-vpn shared cache) must NOT be
 * passed here; see docs/ADS_SERVER_POLICY_2026_12_13.md.
 */
export async function withAdsDirective(response,ctx){
 if(!ctx||!response?.ok)return response;
 let body;
 try{body=await response.clone().json();}catch{return response;}
 if(body?.status!=='success'||typeof body.rawText!=='string'||
    !body.rawText.trim())return response;
 const now=nowOf(ctx);
 let directive;
 try{
  directive=await transaction(async client=>{
   let state=await ensureState(client,ctx,now);
   const today=now.toISOString().slice(0,10);
   const sameDay=state.day&&
    new Date(state.day).toISOString().slice(0,10)===today;
   const newlyMissed=await expireTokens(client,ctx,now);
   state=(await client.query(
    `UPDATE spdecode_shop.ads_state SET
       total_decodes=total_decodes+1,
       day=$2::date,
       day_decodes=CASE WHEN $3 THEN day_decodes+1 ELSE 1 END,
       day_required=CASE WHEN $3 THEN day_required ELSE 0 END,
       missed=missed+$4,updated_at=now()
     WHERE device_hash=$1 RETURNING *`,
    [ctx.deviceHash,today,sameDay,newlyMissed])).rows[0];
   const pending=(await client.query(
    `SELECT 1 FROM spdecode_shop.ads_tokens
      WHERE device_hash=$1 AND state='issued' AND expires_at>$2 LIMIT 1`,
    [ctx.deviceHash,now])).rows[0];
   const decision=decideAds({premium:ctx.premium,
    totalDecodes:Number(state.total_decodes),
    dayRequired:state.day_required,
    lastRequiredAt:state.last_required_at,
    lastDisplayedAt:state.last_displayed_at,
    pendingIssued:!!pending,now},ctx.cfg);
   if(!decision.required)
    return {required:false,token:null,expiresAt:null,reason:decision.reason};
   const token=randomBytes(32).toString('base64url');
   const expiresAt=new Date(now.getTime()+ctx.cfg.tokenTtlSeconds*1000);
   await client.query(
    `INSERT INTO spdecode_shop.ads_tokens
       (token_digest,device_hash,account_id,state,expires_at)
     VALUES($1,$2,$3,'issued',$4)`,
    [tokenDigestOf(token),ctx.deviceHash,ctx.accountId,expiresAt]);
   await client.query(
    `UPDATE spdecode_shop.ads_state
       SET day_required=day_required+1,last_required_at=$2,updated_at=now()
     WHERE device_hash=$1`,[ctx.deviceHash,now]);
   return {required:true,token,expiresAt:expiresAt.toISOString(),
    reason:decision.reason};
  },ctx.db);
 }catch{return response;} // Fail open: deliver the decode, legacy pacing.
 const headers=new Headers(response.headers);headers.delete('content-length');
 return new Response(JSON.stringify({...body,ads:directive}),
  {status:response.status,headers});
}

const REPORT_EVENTS=new Set(['displayed','closed','skipped','failed']);
const BENIGN_REASONS=new Set(['load_failed','display_failed','not_ready',
 'no_fill','consent','premium_local']);
const REPORT_REASONS=new Set([...BENIGN_REASONS,'not_shown','other']);

/**
 * Record one impression report. Idempotent: repeating displayed/closed for
 * the same token is a no-op success, so the client outbox can retry safely.
 * A late report for an expired token un-counts its miss.
 */
export async function recordAdsReport(claims,payload,options={}){
 const cfg=options.adsConfig||adsPolicyConfig(options.env||process.env);
 if(!applies(claims,cfg))return {ok:false,code:'ADS_POLICY_DISABLED',status:409};
 const token=payload?.token,event=payload?.event;
 const reason=typeof payload?.reason==='string'&&REPORT_REASONS.has(payload.reason)
  ?payload.reason:null;
 if(typeof token!=='string'||!/^[A-Za-z0-9_-]{32,128}$/.test(token)||
    !REPORT_EVENTS.has(event)||
    ((event==='skipped'||event==='failed')&&!reason))
  return {ok:false,code:'INVALID_REQUEST',status:400};
 const db=options.adsDb||options.db||database();
 const deviceHash=deviceHashOf(claims);
 const now=options.adsNow?new Date(options.adsNow):new Date();
 try{
  return await transaction(async client=>{
   const row=(await client.query(
    `SELECT * FROM spdecode_shop.ads_tokens WHERE token_digest=$1 FOR UPDATE`,
    [tokenDigestOf(token)])).rows[0];
   if(!row||row.device_hash!==deviceHash)
    return {ok:false,code:'ADS_TOKEN_NOT_FOUND',status:404};
   // If the token was bound to an account and the report carries a
   // (verified) different account, reject; a report with no account token
   // is still accepted on device binding alone (user may have logged out).
   if(row.account_id&&payload.accountToken){
    const reporter=await resolveAccountId(payload.accountToken,options);
    if(reporter&&reporter!==row.account_id)
     return {ok:false,code:'ADS_TOKEN_NOT_FOUND',status:404};
   }
   const prior=row.state;
   if(prior==='displayed'&&event==='displayed')
    return {ok:true,state:prior,duplicate:true};
   if(prior==='closed'&&(event==='closed'||event==='displayed'))
    return {ok:true,state:prior,duplicate:true};
   if((prior==='displayed'||prior==='closed')&&
      (event==='skipped'||event==='failed'))
    return {ok:true,state:prior,duplicate:true};
   if(prior==='skipped'&&(event==='skipped'||event==='failed'))
    return {ok:true,state:prior,duplicate:true};
   const nextState=event==='displayed'?'displayed'
    :event==='closed'?'closed':'skipped';
   const benign=nextState!=='skipped'||BENIGN_REASONS.has(reason);
   await client.query(
    `UPDATE spdecode_shop.ads_tokens SET state=$2,reason=$3,reported_at=$4,
       displayed_at=CASE WHEN $2 IN ('displayed','closed')
         THEN COALESCE(displayed_at,$4) ELSE displayed_at END,
       closed_at=CASE WHEN $2='closed' THEN COALESCE(closed_at,$4)
         ELSE closed_at END,
       missed_counted=false
     WHERE token_digest=$1`,
    [row.token_digest,nextState,reason,now]);
   if(row.missed_counted&&benign){
    // Late honest report from the outbox: forgive the counted miss and
    // lift a cooldown that no longer has enough misses behind it.
    await client.query(
     `UPDATE spdecode_shop.ads_state
        SET missed=GREATEST(missed-1,0),
            blocked_until=CASE WHEN GREATEST(missed-1,0)<$3
              THEN NULL ELSE blocked_until END,
            last_displayed_at=CASE WHEN $4 THEN $2 ELSE last_displayed_at END,
            updated_at=now()
      WHERE device_hash=$1`,
     [deviceHash,now,cfg.missedLimit,nextState!=='skipped']);
   }else if(nextState!=='skipped'){
    await client.query(
     `UPDATE spdecode_shop.ads_state
        SET missed=0,blocked_until=NULL,last_displayed_at=$2,updated_at=now()
      WHERE device_hash=$1`,[deviceHash,now]);
   }else if(!benign&&prior==='issued'){
    // Explicit not_shown/other: counts as a miss immediately.
    await client.query(
     `UPDATE spdecode_shop.ads_state SET missed=missed+1,updated_at=now()
       WHERE device_hash=$1`,[deviceHash]);
   }
   return {ok:true,state:nextState,duplicate:false};
  },db);
 }catch{return {ok:false,code:'SERVICE_UNAVAILABLE',status:503};}
}

/** V2 op 31 handler. Bound claims only; the account token, when present,
 * lives inside the HPKE envelope like every other decode operation.
 * Two shapes, both unmetered (never 429 for rate reasons):
 *  - legacy single report {token,event,reason?,accountToken?} (old APKs);
 *  - batched backlog {events:[{token,event,reason?},...],accountToken?}
 *    so a queued outbox drains in ONE request instead of a burst.
 * Batch replies carry per-event results. A transient storage failure
 * (503) fails the whole batch so the client keeps its queue and retries
 * (reports are idempotent); definitive per-event rejections (unknown
 * token, policy disabled, malformed event) are reported per event with
 * HTTP 200 so one poison entry never blocks the rest of the queue. */
export const ADS_REPORT_BATCH_MAX=128;
export async function adsReportRequest(request,options={}){
 const claims=boundRequestClaims(request);
 if(!claims||claims.hpke!==true||claims.scope!=='decode'||
    typeof claims.key!=='string')
  return jsonReply({error:{code:'UNAUTHORIZED'}},401);
 let payload;
 try{payload=await request.clone().json();}
 catch{return jsonReply({error:{code:'INVALID_REQUEST'}},400);}
 if(!payload||typeof payload!=='object'||Array.isArray(payload))
  return jsonReply({error:{code:'INVALID_REQUEST'}},400);
 if(payload.events!==undefined){
  if(Object.keys(payload).some(key=>!['events','accountToken'].includes(key))||
     !Array.isArray(payload.events)||payload.events.length<1||
     payload.events.length>ADS_REPORT_BATCH_MAX||
     payload.events.some(item=>!item||typeof item!=='object'||
      Array.isArray(item)||Object.keys(item).some(key=>
       !['token','event','reason'].includes(key))))
   return jsonReply({error:{code:'INVALID_REQUEST'}},400);
  const results=[];
  for(const item of payload.events){
   const result=await recordAdsReport(claims,
    {...item,accountToken:payload.accountToken},options);
   if(!result.ok&&result.status>=503)
    return jsonReply({error:{code:result.code}},result.status);
   results.push(result.ok
    ?{ok:true,state:result.state,duplicate:result.duplicate===true}
    :{ok:false,code:result.code});
  }
  return jsonReply({status:'success',ads:{batch:true,
   accepted:results.filter(r=>r.ok).length,results}},200);
 }
 if(Object.keys(payload).some(key=>
     !['token','event','reason','accountToken'].includes(key)))
  return jsonReply({error:{code:'INVALID_REQUEST'}},400);
 const result=await recordAdsReport(claims,payload,options);
 if(!result.ok)return jsonReply({error:{code:result.code}},result.status);
 return jsonReply({status:'success',ads:{state:result.state,
  duplicate:result.duplicate===true}},200);
}
