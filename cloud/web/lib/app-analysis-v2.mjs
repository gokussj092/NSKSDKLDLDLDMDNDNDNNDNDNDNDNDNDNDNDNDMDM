/**
 * App analysis over the V2 transport (ops 25-30). Same auth model as the
 * apk-qa gateway (f7-apk-qa-gateway.mjs): bound V2 session claims (HPKE +
 * device key + scope decode) PLUS a commercial account token inside the
 * JSON body, verified with verifyApkAccount. requireAccount (Better Auth
 * cookie/session) is NOT used here: the V2 client has no browser session,
 * it carries the account Bearer token in the body.
 *
 * No enabled-gate here by design (the V1 preflight had none either):
 * startJob and reserveCredit apply their own APP_ANALYSIS_DISABLED /
 * credit gates (503). The device binding is never trusted from the
 * client: deviceKeyHash is always derived server-side as
 * sha256(claims.key), and any client-supplied accountToken/accountId/
 * deviceKeyHash is deleted before dispatch. Optional START extras
 * (optionalInputs/sampleFile) pass through to startJob untouched and
 * are never logged here: diagnostics carry only op/code/status.
 */
import {createHash} from 'node:crypto';
import {boundRequestClaims} from './v2-bound-request.mjs';
import {jsonReply} from './responses.mjs';
import {verifyApkAccount} from './f7-apk-qa-gateway.mjs';
import {ShopError} from './commerce/config.mjs';
import {preflight,startJob,appendChunk,finishJob,getJob,listJobs} from './app-analysis.mjs';
import {bodyLimit} from './v2-routes.mjs';

const METHODS=Object.freeze({25:'preflight',26:'start',27:'chunk',28:'finish',29:'status',30:'history'});
// Per-op transport ceiling from v2-routes: op 26 (start) admits the
// optional inputs + 2 MiB sample Base64, op 27 the 2 MiB chunk Base64,
// the rest stay at 4 KiB. Field-level validation lives in startJob.
const MAX_BODY=op=>bodyLimit(op);
const reply=(code,status)=>jsonReply({error:{code}},status);

async function readJSON(request,limit){
 if(request.headers.get('content-type')?.split(';')[0]?.trim()!=='application/json'||
    !request.body||request.headers.has('content-encoding'))throw Error('INVALID_REQUEST');
 const length=Number(request.headers.get('content-length'));
 if(Number.isFinite(length)&&length>limit)throw Error('INPUT_TOO_LARGE');
 const reader=request.body.getReader(),chunks=[];let size=0;
 try{for(;;){
   const {done,value}=await reader.read();if(done)break;
   size+=value.length;if(size>limit){await reader.cancel();throw Error('INPUT_TOO_LARGE');}
   chunks.push(value);
 }}finally{reader.releaseLock();}
 const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
 if(!data||typeof data!=='object'||Array.isArray(data))throw Error('INVALID_REQUEST');
 return data;
}

// Status long-poll (op 29): when the client sends waitMs plus the state it
// already shows (sinceStatus/sinceUpdatedAt/sinceProgressPercent), hold
// the reply until the job actually changes (status/phase/progress/
// updatedAt) or waitMs elapses, answering the usual JobView plus
// {longPoll:true,unchanged}. Without waitMs this is exactly the legacy
// immediate status read, so old APKs are untouched. The wait is capped
// at 25 s and re-reads are plain indexed row reads; a terminal job
// answers at once.
const STATUS_WAIT_MAX_MS=25_000,STATUS_POLL_MS=1_500;
const TERMINAL=new Set(['COMPLETED','COMPLETED_PARTIAL','FAILED','CANCELLED','EXPIRED']);
const isoOf=value=>{
 const time=value instanceof Date?value.getTime():Date.parse(value);
 return Number.isFinite(time)?new Date(time).toISOString():null;
};
async function statusJob(accountId,payload,{db,env,deviceKeyHash}){
 const job=await getJob(accountId,payload.jobId,{db,env,deviceKeyHash});
 const waitMs=Number.isSafeInteger(payload.waitMs)
  ?Math.min(STATUS_WAIT_MAX_MS,Math.max(0,payload.waitMs)):0;
 if(!waitMs||TERMINAL.has(job.status))return job;
 const since={
  status:typeof payload.sinceStatus==='string'?payload.sinceStatus:job.status,
  updatedAt:isoOf(payload.sinceUpdatedAt)??isoOf(job.updatedAt),
  progressPercent:Number.isSafeInteger(payload.sinceProgressPercent)
   ?payload.sinceProgressPercent:job.progressPercent,
 };
 const changed=view=>view.status!==since.status||
  isoOf(view.updatedAt)!==since.updatedAt||
  view.progressPercent!==since.progressPercent;
 if(changed(job))return {...job,longPoll:true,unchanged:false};
 const deadline=Date.now()+waitMs;
 let view=job;
 while(Date.now()<deadline){
  await new Promise(resolve=>setTimeout(resolve,
   Math.min(STATUS_POLL_MS,Math.max(1,deadline-Date.now()))));
  view=await getJob(accountId,payload.jobId,{db,env,deviceKeyHash});
  if(changed(view)||TERMINAL.has(view.status))
   return {...view,longPoll:true,unchanged:false};
 }
 return {...view,longPoll:true,unchanged:true};
}

export async function appAnalysisRequest(request,operation,
 {env=process.env,authenticate=verifyApkAccount,db,root}={}){
 const action=METHODS[operation];
 if(!action)return reply('INVALID_REQUEST',400);
 const claims=boundRequestClaims(request);
 if(!claims||claims.hpke!==true||typeof claims.key!=='string'||
    claims.key.length<32||claims.scope!=='decode'){
   // TEMPORARY diagnostic (preflight failure, 2026-11-16): log only booleans/lengths, never tokens or keys.
   console.error('[spdecode-diag] app-analysis op='+operation+' claims rejected: '+
     'hasClaims='+!!claims+' hpke='+(claims?.hpke)+' keyType='+(typeof claims?.key)+
     ' keyLen='+(typeof claims?.key==='string'?claims.key.length:-1)+' scope='+(claims?.scope));
   return reply('UNAUTHORIZED',401);
 }
 if(request.method!=='POST')return reply('INVALID_REQUEST',405);
 let payload;
 try{payload=await readJSON(request,MAX_BODY(operation));}
 catch(e){const over=e?.message==='INPUT_TOO_LARGE';
   return reply(over?'INPUT_TOO_LARGE':'INVALID_REQUEST',over?413:400);}
 const token=payload.accountToken;
 delete payload.accountToken;delete payload.accountId;delete payload.deviceKeyHash;
 const owner=createHash('sha256').update(claims.key,'utf8').digest('hex');
 let accountId;
 try{
  // A valid device session is NEVER sufficient to initiate commercial work.
  accountId=await authenticate(token);
 }catch(e){
  // TEMPORARY diagnostic (preflight failure, 2026-11-16).
  console.error('[spdecode-diag] app-analysis op='+operation+' authenticate failed: '+
    'shopError='+(e instanceof ShopError)+' code='+(e instanceof ShopError?e.code:'ACCOUNT_AUTH_UNAVAILABLE')+
    ' name='+(e?.name||'?')+' msg='+String(e?.message||'').slice(0,120));
  return reply(e instanceof ShopError?e.code:'ACCOUNT_AUTH_UNAVAILABLE',
    e instanceof ShopError?e.status:503);
 }
 payload.deviceKeyHash=owner;
 try{
  switch(operation){
   case 25:return jsonReply(await preflight(accountId,{db}),200);
   case 26:return jsonReply(await startJob(accountId,payload,{db,env,root}),201);
   case 27:return jsonReply(await appendChunk(accountId,payload,{db,env,root}),200);
   case 28:return jsonReply(await finishJob(accountId,payload,{db,env,root}),200);
   case 29:return jsonReply(await statusJob(accountId,payload,{db,env,deviceKeyHash:owner}),200);
   case 30:return jsonReply(await listJobs(accountId,{db,env}),200);
   default:return reply('INVALID_REQUEST',400);
  }
 }catch(e){
  // TEMPORARY diagnostic (preflight failure, 2026-11-16).
  console.error('[spdecode-diag] app-analysis op='+operation+' handler failed: '+
    'shopError='+(e instanceof ShopError)+' code='+(e instanceof ShopError?e.code:'APP_ANALYSIS_UNAVAILABLE')+
    ' name='+(e?.name||'?')+' msg='+String(e?.message||'').slice(0,120));
  if(e instanceof ShopError)return reply(e.code,e.status);
  return reply('APP_ANALYSIS_UNAVAILABLE',503);
 }
}
