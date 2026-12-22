/** C16 problem observability (server/panel only, 2026-12-21).
 *
 * Privacy contract, same as C9/C14: only bounded enums, slugs, size
 * buckets, counts and timestamps are stored. Never file names, payload
 * or decoded content, credentials, URLs, IPs, account identities or
 * support message text. A support link stores only the internal thread
 * UUID + problem id and is only ever read back masked (first 8 chars)
 * inside the authenticated admin diagnostics response.
 *
 * Storage is Redis only (the existing ops pattern; no PG migration, so
 * a deploy never needs a migrate step for this feature):
 *  - spc16:counters:<day> / spc16:totals   app|route|version|outcome
 *  - spc16:problems (+counts/days/versions) problem registry + state
 *  - spc16:samples                          safe samples, capped
 *  - spc16:partials:<day>                   sealed-field usage counts
 *  - spc16:live:<day> / spc16:live-state    live origin health
 *  - spc16:alert-queue                      new/regressed alerts,
 *    queued for the 06:30-21:30 America/Tijuana notice window;
 *    nothing is ever sent from here, the panel only shows the queue
 *  - spc16:support-links, spc16:deployments internal links + markers
 * Daily hashes expire after 35 days; the problem registry, totals,
 * alert queue, support links and deployment markers persist (bounded
 * by caps below) so state/regression history survives the 8-day
 * C9/C14 retention.
 */
import {createHash,randomUUID} from "node:crypto";

export const PROBLEM_STATES=Object.freeze(
 ["new","reviewing","fixed","verified","regressed"]);
export const OBS_ROUTES=Object.freeze(["file","text","cloud","live","other"]);
const ROUTE_SET=new Set(OBS_ROUTES);
const STATE_SET=new Set(PROBLEM_STATES);
const DAY_TTL=35*86400;
const MAX_PROBLEMS=500,MAX_SAMPLES=150,MAX_ALERTS=200,MAX_DEPLOYMENTS=50;
const SLUG=/^[a-z0-9][a-z0-9._-]{0,47}$/;
const CODE=/^[A-Z][A-Z0-9_]{2,49}$/;
const VERSION=/^\d{1,3}(?:\.\d{1,3}){0,3}$/;
const UUID=/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const COMMIT=/^[0-9a-f]{7,40}$/i;
const dayOf=ms=>new Date(ms).toISOString().slice(0,10);
const slug=value=>typeof value==="string"&&SLUG.test(value.toLowerCase())
 ?value.toLowerCase():"unknown";
const versionOf=value=>typeof value==="string"&&VERSION.test(value)
 ?value:"not-provided";
const codeOf=value=>typeof value==="string"&&CODE.test(value)?value:"OTHER_ERROR";
export const sizeBucketOf=bytes=>Number.isSafeInteger(bytes)&&bytes>=0
 ?bytes===0?"0 B":bytes<=65536?"≤64 KiB":bytes<=1048576?"≤1 MiB"
  :bytes<=8388608?"≤8 MiB":">8 MiB":"unknown";

/** Cause grouping: many codes, one operator-facing cause. */
const CAUSES={
 ENGINE_TIMEOUT:"timeout",REMOTE_PROVIDER_UNAVAILABLE:"provider-network",
 REMOTE_NETWORK_DENIED:"provider-network",SERVICE_UNAVAILABLE:"provider-network",
 REMOTE_CONFIG_UNAVAILABLE:"provider-network",NETWORK_ERROR:"provider-network",
 ENGINE_UNAVAILABLE:"engine",REMOTE_DECODER_FAILED:"engine",
 DECODE_FAILED:"engine",REMOTE_RESPONSE_INVALID:"response",
 REMOTE_INTEGRITY_FAILED:"response",OUTPUT_INVALID:"response",
 OUTPUT_INVALID_UTF8:"response",OUTPUT_TOO_LARGE:"response",
 INVALID_WORKER_RESULT:"response",REMOTE_TOO_LARGE:"response",
 UNSUPPORTED_FORMAT:"compatibility",UNSUPPORTED_VERSION:"compatibility",
 UNSUPPORTED_CONFIG_VERSION:"compatibility",UNSUPPORTED_VARIANT:"compatibility",
 UNSUPPORTED_METHOD:"compatibility",NPVS_PROTECTION_UNSUPPORTED:"compatibility",
 ENCRYPTED_FIELDS_PENDING:"sealed-fields",PARTIAL_SOURCE_FAILURE:"partial-source",
 HC_UNRESOLVED_FIELDS:"sealed-fields",
 PASSWORD_REQUIRED:"credentials",HWID_REQUIRED:"credentials",
 HWID_PASSWORD_REQUIRED:"credentials",PRIVATE_KEY_REQUIRED:"credentials",
 AUTH_FAILED:"credentials",INVALID_CREDENTIALS:"credentials",
 RECIPIENT_MISMATCH:"credentials",NPVS_APPKEY_AUTH_FAILED:"credentials",
 CATALOG_DOWNLOAD_FAILED:"catalog",PRIVATE_DNS_ADBLOCK:"catalog",
 PRIVATE_DNS_ACTIVE:"catalog",
};
export const causeForCode=code=>CAUSES[code]||"other";

/** Route (archivo/texto/nube/vivo) from the existing worker `kind`. */
export function routeForKind(kind,route){
 if(ROUTE_SET.has(route))return route;
 return kind==="file"?"file":kind==="text"?"text":kind==="ehi"?"cloud"
  :kind==="server-vpn"||kind==="catalog"?"live":"other";
}

/** Sealed field names only: slug paths, array indices collapsed, no values. */
export function sanitizeSealedFields(fields){
 const out=[];
 for(const raw of Array.isArray(fields)?fields:[]){
  if(typeof raw!=="string")continue;
  const clean=raw.toLowerCase().replace(/\[\d+\]/g,"")
   .split(".").filter(part=>part&&!/^\d+$/.test(part)).join(".");
  if(/^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*){0,5}$/.test(clean)&&
     clean.length<=64&&!out.includes(clean))out.push(clean);
  if(out.length>=20)break;
 }
 return out;
}

/**
 * Extract only the safe partial summary from a worker result body:
 * whether it is partial, the sealed field *names* (never values) and a
 * bounded sealed count. Returns null for complete results.
 */
export function safePartialSummary(body){
 if(!body||typeof body!=="object"||body.isPartial!==true)return null;
 const doc=body.structuredJson&&typeof body.structuredJson==="object"
  ?body.structuredJson:{};
 const status=doc.decryptionStatus&&typeof doc.decryptionStatus==="object"
  ?doc.decryptionStatus:{};
 const fields=[];
 for(const key of ["locations","sealedFields","failedFields","failed_fields",
     "missingFields","unresolvedFields"])
  if(Array.isArray(status[key]))fields.push(...status[key]);
 if(Array.isArray(doc.sources))
  for(const source of doc.sources)
   if(source&&source.status==="error"&&typeof source.name==="string")
    fields.push("source."+source.name);
 let sealedCount=null;
 for(const key of ["unresolvedFields","sealedFields","failed","failedFields",
     "missing","pending"])
  if(Number.isSafeInteger(status[key])&&status[key]>=0)
   sealedCount=Math.max(sealedCount||0,Math.min(status[key],100000));
 const warnings=(Array.isArray(body.warnings)?body.warnings:[])
  .filter(w=>typeof w==="string"&&CODE.test(w)).slice(0,4);
 return {isPartial:true,sealedFields:sanitizeSealedFields(fields),
  sealedCount,warnings};
}

export function sanitizeOutcomeMeta(meta={}){
 const partial=meta.partial&&meta.partial.isPartial===true?meta.partial:null;
 const code=codeOf(meta.errorCode||meta.code);
 let outcome=["success","failed","warning"].includes(meta.outcome)
  ?meta.outcome:"failed";
 if(partial||code==="ENCRYPTED_FIELDS_PENDING"||
    code==="PARTIAL_SOURCE_FAILURE"||code==="HC_UNRESOLVED_FIELDS")
  outcome="partial";
 const route=routeForKind(meta.kind,meta.route);
 const format=slug(meta.format);
 const app=slug(meta.app||(meta.kind==="text"?"unknown":meta.format));
 return {app,format,route,
  variant:slug(meta.variant||meta.formatVersion),
  version:versionOf(meta.appVersion||meta.version),
  code:outcome==="success"?"":code,cause:causeForCode(code),outcome,
  sizeBucket:sizeBucketOf(meta.bytes),
  latencyMs:Number.isFinite(meta.latencyMs)&&meta.latencyMs>=0
   ?Math.min(300000,Math.round(meta.latencyMs)):null,
  origin:slug(meta.origin||meta.app||meta.format),
  source:meta.source==="internal-refresh"?"internal-refresh":"user",
  sealedFields:sanitizeSealedFields(partial?.sealedFields),
  sealedCount:Number.isSafeInteger(partial?.sealedCount)
   ?Math.min(Math.max(partial.sealedCount,0),100000):null};
}

export const problemIdFor=({cause,app,route,variant,code})=>
 createHash("sha256").update([cause,app,route,variant,code].join("|"))
  .digest("hex").slice(0,16);

/* ---- America/Tijuana notice window 06:30-21:30 ---- */
const TZ="America/Tijuana",WINDOW_START=6*60+30,WINDOW_END=21*60+30;
function tijuanaParts(ms){
 const parts=new Intl.DateTimeFormat("en-US",{timeZone:TZ,year:"numeric",
  month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",
  second:"2-digit",hourCycle:"h23"}).formatToParts(new Date(ms));
 return Object.fromEntries(parts.map(p=>[p.type,Number(p.value)]));
}
function tijuanaLocalToUtc(year,month,day,hour,minute){
 // Iterate the zone offset: guess UTC, read back Tijuana wall time, shift.
 let guess=Date.UTC(year,month-1,day,hour,minute);
 for(let i=0;i<3;i++){
  const p=tijuanaParts(guess);
  const seen=Date.UTC(p.year,p.month-1,p.day,p.hour,p.minute,p.second||0);
  const wanted=Date.UTC(year,month-1,day,hour,minute);
  if(seen===wanted)break;
  guess+=wanted-seen;
 }
 return guess;
}
/**
 * Notice window for new/regressed alerts. Inside 06:30-21:30 Tijuana
 * the alert is ready immediately; outside it is only queued with a
 * deliverAfter of the next 06:30 Tijuana. Nothing is sent from here.
 */
export function tijuanaAlertWindow(nowMs=Date.now()){
 const p=tijuanaParts(nowMs),minutes=p.hour*60+p.minute;
 const inWindow=minutes>=WINDOW_START&&minutes<WINDOW_END;
 let deliverAfter=nowMs;
 if(!inWindow){
  const base=new Date(Date.UTC(p.year,p.month-1,p.day));
  if(minutes>=WINDOW_END)base.setUTCDate(base.getUTCDate()+1);
  deliverAfter=tijuanaLocalToUtc(base.getUTCFullYear(),base.getUTCMonth()+1,
   base.getUTCDate(),6,30);
 }
 return {timezone:TZ,window:"06:30-21:30",inWindow,
  deliverAfter:new Date(deliverAfter).toISOString()};
}

const parseJson=raw=>{try{return JSON.parse(raw);}catch{return null;}};
const countOf=value=>{const n=Number(value);return Number.isSafeInteger(n)&&n>0?n:0;};
const rate=(part,total)=>total?Math.round(part/total*1000)/10:null;
const sampleSeenAt=new Map();

async function enqueueAlert(redis,problem,type,nowMs){
 // One queued alert per problem+type per UTC day; the queue is the
 // deliverable (panel), no external send happens in this module.
 const cooldownKey="spc16:alert-cooldown:"+dayOf(nowMs);
 const cooldownField=problem.id+"|"+type;
 const seen=typeof redis.hGet==="function"
  ?await redis.hGet(cooldownKey,cooldownField).catch(()=>null):null;
 if(seen)return null;
 const win=tijuanaAlertWindow(nowMs);
 const alert={id:randomUUID(),problemId:problem.id,type,
  cause:problem.cause,app:problem.app,route:problem.route,
  variant:problem.variant,code:problem.code,
  at:new Date(nowMs).toISOString(),deliverAfter:win.deliverAfter,
  timezone:win.timezone,window:win.window,
  status:win.inWindow?"ready":"queued"};
 await redis.hSet(cooldownKey,cooldownField,"1");
 await redis.expire(cooldownKey,2*86400);
 await redis.lPush("spc16:alert-queue",JSON.stringify(alert));
 await redis.lTrim("spc16:alert-queue",0,MAX_ALERTS-1);
 return alert;
}

/**
 * Record one classified worker/catalog outcome. Best-effort by design:
 * callers wrap in try/catch so observability never changes a decode
 * result. Returns the problem id for failure/partial/warning, else null.
 */
export async function recordProblemOutcome(redis,meta,{now=Date.now()}={}){
 if(!redis)return null;
 const safe=sanitizeOutcomeMeta(meta);
 const day=dayOf(now),at=new Date(now).toISOString();
 const counterField=[safe.app,safe.route,safe.version,safe.outcome].join("|");
 const tx=redis.multi();
 // Internal refresh keeps live-origin health + problem registry below, but
 // never enters user success/failure/partial rates.
 const internal=safe.source==="internal-refresh";
 if(!internal){
  tx.hIncrBy("spc16:counters:"+day,counterField,1);
  tx.expire("spc16:counters:"+day,DAY_TTL);
  tx.hIncrBy("spc16:totals",counterField,1);
 }
 if(!internal&&safe.outcome==="partial"){
  const prefix=safe.app+"|"+safe.route+"|";
  tx.hIncrBy("spc16:partials:"+day,prefix+"__partials",1);
  if(safe.sealedCount!==null)
   tx.hIncrBy("spc16:partials:"+day,prefix+"__sealed",safe.sealedCount);
  for(const field of safe.sealedFields.length?safe.sealedFields:["unknown"])
   tx.hIncrBy("spc16:partials:"+day,prefix+field,1);
  tx.expire("spc16:partials:"+day,DAY_TTL);
 }
 if(safe.route==="live"){
  const prefix=safe.origin+"|";
  tx.hIncrBy("spc16:live:"+day,prefix+safe.outcome,1);
  if(safe.outcome!=="success")
   tx.hIncrBy("spc16:live:"+day,prefix+"cause:"+safe.cause,1);
  if(safe.latencyMs!==null){
   tx.hIncrBy("spc16:live:"+day,prefix+"lat:sum",safe.latencyMs);
   tx.hIncrBy("spc16:live:"+day,prefix+"lat:count",1);
  }
  tx.expire("spc16:live:"+day,DAY_TTL);
 }
 await tx.exec();

 if(safe.route==="live"){
  const prevRaw=typeof redis.hGet==="function"
   ?await redis.hGet("spc16:live-state",safe.origin).catch(()=>null):null;
  const prev=parseJson(prevRaw)||{origin:safe.origin};
  const next={...prev,origin:safe.origin,lastAt:at,
   lastOutcome:safe.outcome,lastLatencyMs:safe.latencyMs,
   lastSuccessAt:safe.outcome==="success"?at:prev.lastSuccessAt||null,
   lastPartialAt:safe.outcome==="partial"?at:prev.lastPartialAt||null,
   lastFailureAt:safe.outcome==="failed"?at:prev.lastFailureAt||null,
   lastCause:safe.outcome==="success"?prev.lastCause||null:safe.cause,
   failuresSinceSuccess:safe.outcome==="success"?0
    :(prev.failuresSinceSuccess||0)+(safe.outcome==="failed"?1:0)};
  await redis.hSet("spc16:live-state",safe.origin,JSON.stringify(next));
 }
 if(safe.outcome==="success")return null;

 const id=problemIdFor(safe);
 const existingRaw=typeof redis.hGet==="function"
  ?await redis.hGet("spc16:problems",id).catch(()=>null):null;
 const existing=parseJson(existingRaw);
 const isNew=!existing;
 const registrySize=isNew&&typeof redis.hLen==="function"
  ?await redis.hLen("spc16:problems").catch(()=>0):0;
 if(isNew&&registrySize>=MAX_PROBLEMS){
  // Registry full: counters/samples still record, state tracking for
  // brand-new tuples pauses instead of growing Redis without bound.
  return id;
 }
 const regressed=existing&&["fixed","verified"].includes(existing.state)&&
  ["failed","partial"].includes(safe.outcome);
 const problem={...(existing||{}),id,cause:safe.cause,app:safe.app,
  format:safe.format,route:safe.route,variant:safe.variant,code:safe.code,
  firstSeen:existing?.firstSeen||at,lastSeen:at,
  state:regressed?"regressed":existing?.state||"new",
  stateAt:regressed?at:existing?.stateAt||at,
  commit:existing?.commit||null,note:existing?.note||null,
  history:Array.isArray(existing?.history)?existing.history:[]};
 if(regressed)problem.history=[...problem.history,
  {state:"regressed",at,commit:null,note:"auto: new occurrence after "+
   existing.state}].slice(-10);
 const ptx=redis.multi();
 ptx.hSet("spc16:problems",id,JSON.stringify(problem));
 ptx.hIncrBy("spc16:problem-counts",id,1);
 ptx.hIncrBy("spc16:problem-days:"+day,id,1);
 ptx.expire("spc16:problem-days:"+day,DAY_TTL);
 ptx.hIncrBy("spc16:problem-versions",id+"|"+safe.version,1);
 await ptx.exec();

 // Safe sample: format/variant/size/code only, 1/min per problem.
 const lastSample=sampleSeenAt.get(id)||0;
 if(now-lastSample>=60000){
  if(sampleSeenAt.size>=512)sampleSeenAt.clear();
  sampleSeenAt.set(id,now);
  await redis.lPush("spc16:samples",JSON.stringify({id:randomUUID(),at,
   problemId:id,app:safe.app,format:safe.format,route:safe.route,
   variant:safe.variant,sizeBucket:safe.sizeBucket,code:safe.code,
   cause:safe.cause,version:safe.version,outcome:safe.outcome,
   sealedFields:safe.sealedFields,sealedCount:safe.sealedCount}));
  await redis.lTrim("spc16:samples",0,MAX_SAMPLES-1);
 }
 if((isNew||regressed)&&["failed","partial"].includes(safe.outcome))
  await enqueueAlert(redis,problem,regressed?"regressed":"new",now);
 return id;
}

function aggregateCounters(hashes){
 const byAppRoute=new Map(),byVersion=new Map(),byRoute=new Map();
 const overall={attempts:0,success:0,partial:0,warning:0,failed:0};
 const bump=(map,key,outcome,count,extra)=>{
  const row=map.get(key)||{...extra,attempts:0,success:0,partial:0,
   warning:0,failed:0};
  row.attempts+=count;row[outcome]+=count;map.set(key,row);
 };
 for(const hash of hashes)for(const [field,raw] of Object.entries(hash||{})){
  const parts=field.split("|");if(parts.length!==4)continue;
  const [app,route,version,outcome]=parts,count=countOf(raw);
  if(!count||!ROUTE_SET.has(route)||
     !["success","partial","warning","failed"].includes(outcome))continue;
  overall.attempts+=count;overall[outcome]+=count;
  bump(byAppRoute,app+"|"+route,outcome,count,{app,route});
  bump(byVersion,version,outcome,count,{version});
  bump(byRoute,route,outcome,count,{route});
 }
 const finish=row=>({...row,successRate:rate(row.success,row.attempts),
  partialRate:rate(row.partial,row.attempts),
  failureRate:rate(row.failed,row.attempts)});
 return {overall:finish(overall),
  byAppRoute:[...byAppRoute.values()].map(finish)
   .sort((a,b)=>b.attempts-a.attempts).slice(0,100),
  byVersion:[...byVersion.values()].map(finish)
   .sort((a,b)=>b.attempts-a.attempts).slice(0,30),
  byRoute:[...byRoute.values()].map(finish)
   .sort((a,b)=>b.attempts-a.attempts)};
}
const diffAggregate=(current,before)=>{
 const sub=(now,old)=>{const row={attempts:0,success:0,partial:0,
   warning:0,failed:0};
  for(const key of Object.keys(row))
   row[key]=Math.max(0,(now?.[key]||0)-(old?.[key]||0));
  return {...row,successRate:rate(row.success,row.attempts),
   partialRate:rate(row.partial,row.attempts),
   failureRate:rate(row.failed,row.attempts)};};
 const mapDiff=(nowRows,oldRows,keyOf)=>{
  const old=new Map((oldRows||[]).map(r=>[keyOf(r),r]));
  return (nowRows||[]).map(r=>({...r,...sub(r,old.get(keyOf(r)))}))
   .filter(r=>r.attempts>0).sort((a,b)=>b.attempts-a.attempts).slice(0,100);
 };
 return {overall:sub(current.overall,before?.overall),
  byAppRoute:mapDiff(current.byAppRoute,before?.byAppRoute,
   r=>r.app+"|"+r.route),
  byVersion:mapDiff(current.byVersion,before?.byVersion,r=>r.version)};
};

/** Full panel read: grouping, rates, top-10, partials, live, queue. */
export async function readProblemObservability(redis,days=7,{now=Date.now()}={}){
 if(![1,7].includes(days))throw Error("INVALID_RANGE");
 const dates=Array.from({length:days},(_,i)=>dayOf(now-i*86400000));
 const [counterHashes,totalsHash,registry,counts,versionCounts,
  partialHashes,liveHashes,liveStates,sampleRows,alertRows,links,
  deploymentRows,problemDayHashes]=await Promise.all([
  Promise.all(dates.map(d=>redis.hGetAll("spc16:counters:"+d).catch(()=>({})))),
  redis.hGetAll("spc16:totals").catch(()=>({})),
  redis.hGetAll("spc16:problems").catch(()=>({})),
  redis.hGetAll("spc16:problem-counts").catch(()=>({})),
  redis.hGetAll("spc16:problem-versions").catch(()=>({})),
  Promise.all(dates.map(d=>redis.hGetAll("spc16:partials:"+d).catch(()=>({})))),
  Promise.all(dates.map(d=>redis.hGetAll("spc16:live:"+d).catch(()=>({})))),
  redis.hGetAll("spc16:live-state").catch(()=>({})),
  redis.lRange("spc16:samples",0,MAX_SAMPLES-1).catch(()=>[]),
  redis.lRange("spc16:alert-queue",0,MAX_ALERTS-1).catch(()=>[]),
  redis.hGetAll("spc16:support-links").catch(()=>({})),
  redis.lRange("spc16:deployments",0,MAX_DEPLOYMENTS-1).catch(()=>[]),
  Promise.all(dates.map(d=>redis.hGetAll("spc16:problem-days:"+d).catch(()=>({})))),
 ]);
 const period=aggregateCounters(counterHashes);
 const totals=aggregateCounters([totalsHash]);
 const periodCounts=new Map();
 for(const hash of problemDayHashes)
  for(const [id,raw] of Object.entries(hash||{}))
   periodCounts.set(id,(periodCounts.get(id)||0)+countOf(raw));
 const versionsByProblem=new Map();
 for(const [field,raw] of Object.entries(versionCounts||{})){
  const at=field.lastIndexOf("|");if(at<1)continue;
  const id=field.slice(0,at),version=field.slice(at+1);
  const list=versionsByProblem.get(id)||[];
  list.push({version,count:countOf(raw)});versionsByProblem.set(id,list);
 }
 const linksByProblem=new Map();
 for(const [threadId,raw] of Object.entries(links||{})){
  const link=parseJson(raw);
  if(!link||typeof link.problemId!=="string"||!UUID.test(threadId))continue;
  const list=linksByProblem.get(link.problemId)||[];
  // Masked reference only: never account, name or message content.
  list.push({threadRef:threadId.slice(0,8),at:link.at||null});
  linksByProblem.set(link.problemId,list);
 }
 const problems=Object.values(registry||{}).map(parseJson)
  .filter(p=>p&&typeof p.id==="string"&&STATE_SET.has(p.state))
  .map(p=>{const support=linksByProblem.get(p.id)||[];
   return {...p,count:countOf(counts?.[p.id]),
    periodCount:periodCounts.get(p.id)||0,
    versions:(versionsByProblem.get(p.id)||[])
     .sort((a,b)=>b.count-a.count).slice(0,10),
    supportLinks:support.length,supportRefs:support.slice(0,10)};})
  .sort((a,b)=>b.periodCount-a.periodCount||b.count-a.count||
   String(b.lastSeen).localeCompare(String(a.lastSeen)));
 const periodProblemTotal=problems.reduce((s,p)=>s+p.periodCount,0);
 const top10=problems.filter(p=>p.periodCount>0).slice(0,10)
  .map(p=>({...p,share:rate(p.periodCount,periodProblemTotal)}));
 const causeMap=new Map();
 for(const p of problems){
  const group=causeMap.get(p.cause)||{cause:p.cause,periodCount:0,
   count:0,problems:[]};
  group.periodCount+=p.periodCount;group.count+=p.count;
  if(group.problems.length<20)group.problems.push(p);
  causeMap.set(p.cause,group);
 }
 const byCause=[...causeMap.values()]
  .sort((a,b)=>b.periodCount-a.periodCount||b.count-a.count);

 const partialFields=new Map(),partialApps=new Map();
 for(const hash of partialHashes)
  for(const [field,raw] of Object.entries(hash||{})){
   const parts=field.split("|");if(parts.length!==3)continue;
   const [app,route,name]=parts,count=countOf(raw);if(!count)continue;
   const appRow=partialApps.get(app+"|"+route)||
    {app,route,partials:0,sealedFields:0};
   if(name==="__partials")appRow.partials+=count;
   else if(name==="__sealed")appRow.sealedFields+=count;
   else{
    const key=app+"|"+route+"|"+name;
    const row=partialFields.get(key)||{app,route,field:name,count:0};
    row.count+=count;partialFields.set(key,row);
   }
   partialApps.set(app+"|"+route,appRow);
  }
 const partials={byAppRoute:[...partialApps.values()]
   .sort((a,b)=>b.partials-a.partials).slice(0,50),
  // Sealed fields ordered by usage (most frequent first).
  fields:[...partialFields.values()].sort((a,b)=>b.count-a.count||
   a.field.localeCompare(b.field)).slice(0,100)};

 const livePeriod=new Map();
 for(const hash of liveHashes)
  for(const [field,raw] of Object.entries(hash||{})){
   const at=field.indexOf("|");if(at<1)continue;
   const origin=field.slice(0,at),rest=field.slice(at+1),count=countOf(raw);
   const row=livePeriod.get(origin)||{origin,success:0,partial:0,
    warning:0,failed:0,causes:{},latencySum:0,latencyCount:0};
   if(["success","partial","warning","failed"].includes(rest))row[rest]+=count;
   else if(rest.startsWith("cause:"))row.causes[rest.slice(6)]=
    (row.causes[rest.slice(6)]||0)+count;
   else if(rest==="lat:sum")row.latencySum+=count;
   else if(rest==="lat:count")row.latencyCount+=count;
   livePeriod.set(origin,row);
  }
 const liveOrigins=new Set([...livePeriod.keys(),
  ...Object.keys(liveStates||{})]);
 const live=[...liveOrigins].map(origin=>{
  const state=parseJson(liveStates?.[origin])||{};
  const row=livePeriod.get(origin)||{success:0,partial:0,warning:0,
   failed:0,causes:{},latencySum:0,latencyCount:0};
  const attempts=row.success+row.partial+row.warning+row.failed;
  return {origin,attempts,success:row.success,partial:row.partial,
   failed:row.failed,successRate:rate(row.success,attempts),
   causes:Object.entries(row.causes).map(([cause,count])=>({cause,count}))
    .sort((a,b)=>b.count-a.count),
   meanLatencyMs:row.latencyCount?Math.round(row.latencySum/row.latencyCount):null,
   lastSuccessAt:state.lastSuccessAt||null,
   lastPartialAt:state.lastPartialAt||null,
   lastFailureAt:state.lastFailureAt||null,lastAt:state.lastAt||null,
   lastOutcome:state.lastOutcome||null,lastCause:state.lastCause||null,
   lastLatencyMs:state.lastLatencyMs??null,
   failuresSinceSuccess:state.failuresSinceSuccess||0,
   minutesSinceSuccess:state.lastSuccessAt
    ?Math.max(0,Math.round((now-Date.parse(state.lastSuccessAt))/60000)):null};
 }).sort((a,b)=>b.failed-a.failed||b.attempts-a.attempts).slice(0,100);

 const alerts=(alertRows||[]).map(parseJson)
  .filter(a=>a&&typeof a.problemId==="string")
  .map(a=>({...a,status:Date.parse(a.deliverAfter)<=now?"ready":"queued"}))
  .slice(0,50);
 const samples=(sampleRows||[]).map(parseJson)
  .filter(s=>s&&typeof s.at==="string").slice(0,50);
 const deployments=(deploymentRows||[]).map(parseJson)
  .filter(d=>d&&typeof d.at==="string")
  .map(d=>({id:d.id,at:d.at,version:d.version,commit:d.commit,
    note:d.note||null,before:d.snapshot?.overall||null,
    after:diffAggregate(totals,d.snapshot).overall,
    afterByAppRoute:diffAggregate(totals,d.snapshot).byAppRoute.slice(0,20),
    afterByVersion:diffAggregate(totals,d.snapshot).byVersion}))
  .slice(0,20);
 return {days,period,totals,problems:problems.slice(0,100),byCause,top10,
  partials,live,alerts,
  alertQueue:{ready:alerts.filter(a=>a.status==="ready").length,
   queued:alerts.filter(a=>a.status==="queued").length,
   ...tijuanaAlertWindow(now)},
  samples,deployments,
  supportLinks:[...linksByProblem.entries()]
   .flatMap(([problemId,refs])=>refs.map(r=>({problemId,...r}))).slice(0,50),
  retention:{dailyDays:35,registry:"persistent_capped_"+MAX_PROBLEMS}};
}

const cleanNote=value=>typeof value==="string"
 ?value.replace(/[\u0000-\u001f\u007f]/g," ").trim().slice(0,280):"";
/** Admin state change: nuevo/revisión/corregido/verificado/regresó. */
export async function setProblemState(redis,{problemId,state,commit,note}={},
    {now=Date.now()}={}){
 if(typeof problemId!=="string"||!/^[0-9a-f]{16}$/.test(problemId)||
    !STATE_SET.has(state))throw Error("INVALID_PROBLEM_STATE");
 if(commit!==undefined&&commit!==null&&commit!==""&&
    (typeof commit!=="string"||!COMMIT.test(commit)))
  throw Error("INVALID_COMMIT");
 const problem=parseJson(await redis.hGet("spc16:problems",problemId));
 if(!problem)throw Error("PROBLEM_NOT_FOUND");
 const at=new Date(now).toISOString();
 const next={...problem,state,stateAt:at,
  commit:commit?commit.toLowerCase():problem.commit||null,
  note:cleanNote(note)||problem.note||null,
  history:[...(Array.isArray(problem.history)?problem.history:[]),
   {state,at,commit:commit?commit.toLowerCase():null,
    note:cleanNote(note)||null}].slice(-10)};
 await redis.hSet("spc16:problems",problemId,JSON.stringify(next));
 return next;
}
/** Internal support-thread <-> problem link; no client data stored. */
export async function linkSupportThread(redis,{threadId,problemId}={},
    {now=Date.now()}={}){
 if(typeof threadId!=="string"||!UUID.test(threadId)||
    typeof problemId!=="string"||!/^[0-9a-f]{16}$/.test(problemId))
  throw Error("INVALID_SUPPORT_LINK");
 if(!parseJson(await redis.hGet("spc16:problems",problemId)))
  throw Error("PROBLEM_NOT_FOUND");
 const at=new Date(now).toISOString();
 await redis.hSet("spc16:support-links",threadId.toLowerCase(),
  JSON.stringify({problemId,at}));
 return {problemId,threadRef:threadId.slice(0,8).toLowerCase(),at};
}
export async function unlinkSupportThread(redis,{threadId}={}){
 if(typeof threadId!=="string"||!UUID.test(threadId))
  throw Error("INVALID_SUPPORT_LINK");
 if(typeof redis.hDel==="function")
  await redis.hDel("spc16:support-links",threadId.toLowerCase());
 return {threadRef:threadId.slice(0,8).toLowerCase(),unlinked:true};
}
/**
 * Deployment marker with a totals snapshot: before = snapshot,
 * after = current totals minus snapshot, overall and by app/route
 * and by app version. Honest scope: since C16 instrumentation began.
 */
export async function markDeployment(redis,{version,commit,note}={},
    {now=Date.now()}={}){
 if(typeof version!=="string"||!VERSION.test(version))
  throw Error("INVALID_VERSION");
 if(commit!==undefined&&commit!==null&&commit!==""&&
    (typeof commit!=="string"||!COMMIT.test(commit)))
  throw Error("INVALID_COMMIT");
 const totals=aggregateCounters(
  [await redis.hGetAll("spc16:totals").catch(()=>({}))]);
 const marker={id:randomUUID(),at:new Date(now).toISOString(),version,
  commit:commit?commit.toLowerCase():null,note:cleanNote(note)||null,
  snapshot:{overall:totals.overall,byAppRoute:totals.byAppRoute,
   byVersion:totals.byVersion}};
 await redis.lPush("spc16:deployments",JSON.stringify(marker));
 await redis.lTrim("spc16:deployments",0,MAX_DEPLOYMENTS-1);
 return {id:marker.id,at:marker.at,version,commit:marker.commit,
  note:marker.note};
}
