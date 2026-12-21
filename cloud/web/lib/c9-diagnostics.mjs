/** C9 privacy-minimised diagnostics: NO payloads, file names, IP addresses, credentials or URLs. */
import {createHmac,randomUUID} from "node:crypto";
import {recordProblemOutcome} from "./c16-problem-observability.mjs";
const PREFIX="spc9:incidents:",INSTALL="spc9:install:";
const RETENTION=8*86400,INSTALL_RETENTION=32*86400;
const SERVICE_IDS=new Set(["files","httpInjector","serverVpn"]);
const KNOWN_FORMAT=/^[a-z0-9][a-z0-9._-]{0,31}$/;
const KNOWN_ERROR=/^[A-Z][A-Z0-9_]{2,49}$/;
const day=(offset=0)=>new Date(Date.now()-offset*86400000).toISOString().slice(0,10);
const bucket=bytes=>Number.isSafeInteger(bytes)&&bytes>=0
  ? bytes===0?"0 B":bytes<=65536?"≤64 KiB":bytes<=1048576?"≤1 MiB":bytes<=8388608?"≤8 MiB":">8 MiB"
  :"No disponible";
export const sizeBucket=bucket;
const OPERATIONS=new Set(["catalog-challenge","catalog-session","catalog-legacy","catalog-manifest","catalog-chunk","catalog-watch","catalog-client"]);
const STAGES=new Set(["admission","transport","dispatch","hpke-edge","hpke-read","hpke-open","hpke-replay","hpke-unpack","hpke-dispatch","hpke-reply","hpke-seal","session","manifest","chunk","validation","cache","timeout","install","network"]);
const boundedInt=(value,min,max)=>Number.isSafeInteger(value)&&value>=min&&value<=max?value:null;
export function sanitizeDiagnostic({service,format,code,bytes,source,appVersion,severity,operation,stage,status,versionCode,sdk,detail,exceptionClass,previousCatalogVersion,targetCatalogVersion,automatic,attempt}={}){
 if(!SERVICE_IDS.has(service))return null;
 const safeFormat=typeof format==="string"&&KNOWN_FORMAT.test(format)?format:"other";
 const safeCode=typeof code==="string"&&KNOWN_ERROR.test(code)?code:"OTHER_ERROR";
 const safeVersion=typeof appVersion==="string"&&/^\d{1,3}(?:\.\d{1,3}){0,3}$/.test(appVersion)?appVersion:"not-provided";
 const extra={};
 // Catalog-download diagnostics (server-recorded only): fixed enums and
 // bounded integers, never IPs, identities, tokens or request data.
 if(OPERATIONS.has(operation))extra.operation=operation;
 if(STAGES.has(stage))extra.stage=stage;
 const safeStatus=boundedInt(status,400,599);if(safeStatus!==null)extra.status=safeStatus;
 const safeVersionCode=boundedInt(versionCode,1,2147483647);if(safeVersionCode!==null)extra.versionCode=safeVersionCode;
 const safeSdk=boundedInt(sdk,19,100);if(safeSdk!==null)extra.sdk=safeSdk;
 if(typeof detail==="string"&&KNOWN_ERROR.test(detail))extra.detail=detail;
 if(typeof exceptionClass==="string"&&/^[A-Za-z][A-Za-z0-9_]{0,47}$/.test(exceptionClass))extra.exceptionClass=exceptionClass;
 const safePrevious=boundedInt(previousCatalogVersion,0,999999999);if(safePrevious!==null)extra.previousCatalogVersion=safePrevious;
 const safeTarget=boundedInt(targetCatalogVersion,0,999999999);if(safeTarget!==null)extra.targetCatalogVersion=safeTarget;
 if(typeof automatic==="boolean")extra.automatic=automatic;
 const safeAttempt=boundedInt(attempt,0,99);if(safeAttempt!==null)extra.attempt=safeAttempt;
 return {service,format:safeFormat,code:safeCode,sizeBucket:bucket(bytes),
  source:source==="user"?"user":"worker",appVersion:safeVersion,...extra,
  // A reference that expired or was consumed is an expected Cloud lifecycle
  // condition, whether recorded by the backend or reported by a user.
  severity:service==="httpInjector" && safeFormat==="ehi" &&
    safeCode==="REMOTE_CONFIG_UNAVAILABLE" || severity==="warning"?"warning":"error"};
}
export async function recordIncident(redis,properties){
 const safe=sanitizeDiagnostic(properties);
 if(!safe)return null;
 // Never retain the raw input object or an arbitrary user-generated message.
 const event={id:randomUUID(),at:new Date().toISOString(),...safe};
 const key=PREFIX+day();
 await redis.lPush(key,JSON.stringify(event));
 await redis.lTrim(key,0,149);
 await redis.expire(key,RETENTION);
 return event.id;
}
const NON_INCIDENT=new Set(["PASSWORD_REQUIRED","HWID_REQUIRED","HWID_PASSWORD_REQUIRED",
 "PRIVATE_KEY_REQUIRED","RECIPIENT_MISMATCH","NPVS_PROTECTION_UNSUPPORTED",
 "NPVS_APPKEY_AUTH_FAILED","INVALID_CREDENTIALS","AUTH_FAILED",
 "INVALID_INPUT","INVALID_BASE64","INVALID_REQUEST","INPUT_TOO_LARGE",
 "UNSUPPORTED_FORMAT","UNSUPPORTED_VERSION","UNSUPPORTED_METHOD",
 "UNSUPPORTED_VARIANT","UNSUPPORTED_CONFIG_VERSION",
 "USER_CONSENT_REQUIRED","SERVICE_MAINTENANCE"]);
export async function recordAutomaticIncident(redis,outcome,{kind,format,bytes,errorCode}={}){
 if(!["failed","warning"].includes(outcome)||NON_INCIDENT.has(errorCode))return null;
 const service=kind==="ehi"?"httpInjector":kind==="catalog"||kind==="server-vpn"?"serverVpn":"files";
 // Keep diagnostic labels congruent with the privacy-sanitized metric scope.
 const scope=kind==="server-vpn"?format:kind==="catalog"?"nur-catalog":
   kind==="ehi"?"ehi":errorCode==="UNSUPPORTED_FORMAT"&&format!=="npvs"?"other":format||"text";
 // Detailed per-app aggregate (section/app/kind/variant/code) alongside the
 // incident sample; best-effort so diagnostics never change decode outcomes.
 try{await recordDetailedFailure(redis,{
   section:kind==="ehi"?"http-injector":kind==="server-vpn"?"server-vpn":
     kind==="catalog"?"catalog":kind==="text"?"text":"files",
   app:kind==="ehi"?"http-injector":kind==="text"?"unknown":scope,
   kind:kind==="ehi"?"cloud":kind==="server-vpn"?"server-vpn":
     kind==="catalog"?"catalog":kind==="text"?"text":"file",
   variant:"unknown",code:errorCode,source:"worker",
   severity:outcome==="warning"?"warning":"error"});}catch{}
 return recordIncident(redis,{service,format:scope,code:errorCode,bytes,source:"worker",
   severity:outcome==="warning"?"warning":"error"});
}
export async function readIncidents(redis,days=7,baselines={}){
 if(![1,7].includes(days))throw Error("INVALID_RANGE");
 const pages=await Promise.all(Array.from({length:days},(_,i)=>redis.lRange(PREFIX+day(i),0,149)));
 const rows=[];
 for(const page of pages)for(const raw of page){
  try{
   const v=JSON.parse(raw);
   if(!v||typeof v.id!=="string"||!SERVICE_IDS.has(v.service))continue;
   const scope=v.service==="serverVpn"?(v.format==="nur-catalog"?"nur-catalog":"vpn-"+v.format):
     v.service==="httpInjector"?"ehi":v.format;
   const resetAt=[baselines[scope]?.at,baselines["@all"]?.at].filter(Boolean).sort().at(-1);
   if(v.severity!=="warning"&&resetAt&&v.at<=resetAt)continue;
   rows.push(v);
  }catch{}
 }
 return rows.sort((a,b)=>b.at.localeCompare(a.at)).slice(0,150);
}
export async function recordOptInInstallation(redis,rawId,secret){
 // ID is random per app installation. The server never persists it verbatim.
 if(typeof rawId!=="string"||!/^[0-9a-f]{32}$/.test(rawId))throw Error("INVALID_INSTALL_ID");
 if(typeof secret!=="string"||secret.length<32)throw Error("INVALID_SECRET");
 const derived=createHmac("sha256",secret).update("spdecode-install-v1:"+rawId).digest("hex");
 const key=INSTALL+day();
 await redis.pfAdd(key,derived);
 await redis.expire(key,INSTALL_RETENTION);
}
export async function installationStats(redis){
 const activeDay=await redis.pfCount(INSTALL+day());
 const keys=Array.from({length:30},(_,i)=>INSTALL+day(i));
 const monthly=await redis.pfCount(keys);
 return {activeToday:Math.max(0,Number(activeDay)||0),activeLast30Days:Math.max(0,Number(monthly)||0),
   privacy:"cloud_terms_accepted_approximate_installations",retentionDays:32};
}

const CATALOG_OPS=new Map([[1,"catalog-challenge"],[2,"catalog-session"],[10,"catalog-legacy"],[13,"catalog-watch"],[19,"catalog-manifest"],[20,"catalog-chunk"]]);
const catalogRecordedAt=new Map();
/**
 * Record a failed catalog-download step (session admission for the download,
 * legacy bundle, chunk manifest or chunk) into the same privacy-minimised
 * incident store the admin panel reads. Only the operation, stage, HTTP
 * status, sanitized error code/detail and bounded app version/SDK are kept:
 * no IP, identity, token, snapshot or lease data. Identical failures are
 * deduplicated for one minute per process so a retrying client or a chunk
 * flood cannot evict every other incident from the 150/day sample; the panel
 * therefore shows a representative sample, not an exact counter.
 */
export async function recordCatalogDownloadFailure(redis,{op,stage,status,code,detail,versionCode,sdk,appVersion}={}){
 const operation=CATALOG_OPS.get(op);
 if(!operation||!Number.isSafeInteger(status)||status<400)return null;
 const safeCode=typeof code==="string"&&KNOWN_ERROR.test(code)?code:"OTHER_ERROR";
 const key=[operation,stage||"",status,safeCode,detail||"",versionCode||"",sdk||""].join(":");
 // Aggregate counter counts every failure (the incident list below is a
 // deduplicated sample). Field cardinality is bounded by the allowlists:
 // operation:stage:code:versionCode:sdk, unknowns collapsed.
 try{
  if(typeof redis.hIncrBy==="function"){
   const field=[operation,STAGES.has(stage)?stage:"unknown",safeCode,
    boundedInt(versionCode,1,2147483647)??"unknown",boundedInt(sdk,19,100)??"unknown"].join(":");
   const counterKey="spc9:catalog-ops:"+day();
   await redis.hIncrBy(counterKey,field,1);
   await redis.expire(counterKey,RETENTION);
  }
 }catch{}
 try{await recordProblemOutcome(redis,{kind:"catalog",route:"live",
   app:"catalog-download",format:"catalog",variant:operation,
   outcome:"failed",errorCode:safeCode,origin:"catalog-download",
   appVersion});}catch{}
 const now=Date.now();
 if((catalogRecordedAt.get(key)||0)+60000>now)return null;
 if(catalogRecordedAt.size>=256)catalogRecordedAt.clear();
 catalogRecordedAt.set(key,now);
 try{
  return await recordIncident(redis,{service:"serverVpn",format:operation,code:safeCode,
   source:"worker",operation,stage,status,detail,versionCode,sdk,appVersion});
 }catch{return null; /* Diagnostics must never change the download outcome. */}
}

export async function catalogDownloadStats(redis,days=7){
 if(![1,7].includes(days)||typeof redis.hGetAll!=="function")return [];
 const totals=new Map();
 for(let i=0;i<days;i++){
  let values={};try{values=await redis.hGetAll("spc9:catalog-ops:"+day(i))||{};}catch{}
  for(const [field,raw] of Object.entries(values)){
   const parts=field.split(":");
   if(parts.length!==5||!OPERATIONS.has(parts[0]))continue;
   const count=Number(raw);if(!Number.isSafeInteger(count)||count<1)continue;
   totals.set(field,(totals.get(field)||0)+count);
  }
 }
 return [...totals.entries()].map(([field,count])=>{
  const [operation,stage,code,versionCode,sdk]=field.split(":");
  return {operation,stage,code,
   versionCode:versionCode==="unknown"?null:Number(versionCode),
   sdk:sdk==="unknown"?null:Number(sdk),count};
 }).sort((a,b)=>b.count-a.count).slice(0,100);
}

/**
 * Client-reported catalog-download failure: the app queues every final
 * download failure locally (first download, manual update, automatic
 * update) and sends it here once a session works, so local causes the
 * server never sees (cache, validation, timeout, ad-blocking private
 * DNS) become visible in the same panel table. Only sanitized enums,
 * bounded integers and the exception class are kept: no private-DNS
 * hostname, IP, identity, token or file name. The aggregate counter
 * counts every report; the incident list keeps a one-minute
 * deduplicated sample like the server-recorded failures.
 */
export async function recordClientCatalogDownloadFailure(redis,{stage,code,status,exceptionClass,
    appVersion,versionCode,sdk,receivedBytes,previousCatalogVersion,targetCatalogVersion,
    automatic,attempt,privateDnsActive,privateDnsAdBlock}={}){
 const safeStage=STAGES.has(stage)?stage:"network";
 const safeCode=typeof code==="string"&&KNOWN_ERROR.test(code)?code:"OTHER_ERROR";
 const detail=privateDnsAdBlock===true?"PRIVATE_DNS_ADBLOCK":
   privateDnsActive===true?"PRIVATE_DNS_ACTIVE":"NO_PRIVATE_DNS";
 try{
  if(typeof redis.hIncrBy==="function"){
   const field=["catalog-client",safeStage,safeCode,
    boundedInt(versionCode,1,2147483647)??"unknown",boundedInt(sdk,19,100)??"unknown"].join(":");
   const counterKey="spc9:catalog-ops:"+day();
   await redis.hIncrBy(counterKey,field,1);
   await redis.expire(counterKey,RETENTION);
  }
 }catch{}
 try{await recordProblemOutcome(redis,{kind:"catalog",route:"live",
   app:"catalog-download",format:"catalog",variant:"catalog-client",
   outcome:"failed",errorCode:safeCode,origin:"catalog-download",
   bytes:receivedBytes,appVersion});}catch{}
 const key=["catalog-client",safeStage,safeCode,detail,versionCode||"",sdk||""].join(":");
 const now=Date.now();
 if((catalogRecordedAt.get(key)||0)+60000>now)return null;
 if(catalogRecordedAt.size>=256)catalogRecordedAt.clear();
 catalogRecordedAt.set(key,now);
 try{
  return await recordIncident(redis,{service:"serverVpn",format:"catalog-client",code:safeCode,
   bytes:Number.isSafeInteger(receivedBytes)&&receivedBytes>=0?receivedBytes:undefined,
   source:"user",operation:"catalog-client",stage:safeStage,
   status:Number.isSafeInteger(status)&&status>=400?status:undefined,
   detail,exceptionClass,previousCatalogVersion,targetCatalogVersion,automatic,attempt,
   versionCode,sdk,appVersion});
 }catch{return null; /* Diagnostics must never change the client outcome. */}
}

/**
 * Detailed failure aggregate: one Redis hash per UTC day
 * (spc9:errors:YYYY-MM-DD) counting EVERY failure by the bounded tuple
 * section:app:kind:variant:code, plus a one-minute-deduplicated sample
 * list (spc9:errors:sample:YYYY-MM-DD, max 150/day) for recent examples.
 * Only allowlisted enums and bounded slugs/integers are stored: no file
 * names, payloads, credentials, URLs, IPs or identities. Unknown section
 * or kind collapses to "other", unknown app/variant to "unknown" and an
 * unknown code to OTHER_ERROR, so cardinality stays bounded by the
 * catalog of apps/formats and the fixed code shape.
 */
export const DETAILED_SECTIONS=Object.freeze(["files","text","http-injector",
 "server-vpn","catalog","cloud","support","store","app-analysis","other"]);
export const DETAILED_KINDS=Object.freeze(["file","text","cloud","server-vpn",
 "catalog","download","decode","export","report","other"]);
const SECTION_SET=new Set(DETAILED_SECTIONS),KIND_SET=new Set(DETAILED_KINDS);
const SLUG=/^[a-z0-9][a-z0-9._-]{0,47}$/;
const safeSlug=value=>typeof value==="string"&&SLUG.test(value)?value:"unknown";
export function sanitizeDetailedFailure({section,app,kind,variant,code,source,
    severity,appVersion,versionCode,sdk,status}={}){
 const safe={section:SECTION_SET.has(section)?section:"other",
  app:safeSlug(app),kind:KIND_SET.has(kind)?kind:"other",
  variant:safeSlug(variant),
  code:typeof code==="string"&&KNOWN_ERROR.test(code)?code:"OTHER_ERROR",
  source:source==="user"?"user":"worker",
  severity:severity==="warning"?"warning":"error"};
 if(typeof appVersion==="string"&&/^\d{1,3}(?:\.\d{1,3}){0,3}$/.test(appVersion))
  safe.appVersion=appVersion;
 const safeVersionCode=boundedInt(versionCode,1,2147483647);
 if(safeVersionCode!==null)safe.versionCode=safeVersionCode;
 const safeSdk=boundedInt(sdk,19,100);if(safeSdk!==null)safe.sdk=safeSdk;
 const safeStatus=boundedInt(status,400,599);if(safeStatus!==null)safe.status=safeStatus;
 return safe;
}
const detailedField=safe=>[safe.section,safe.app,safe.kind,safe.variant,safe.code].join(":");
const detailedRecordedAt=new Map();
export async function recordDetailedFailure(redis,properties){
 if(!redis)return null;
 const safe=sanitizeDetailedFailure(properties);
 const field=detailedField(safe);
 // Aggregate counts every failure, including sample-deduplicated repeats.
 try{
  if(typeof redis.hIncrBy==="function"){
   const counterKey="spc9:errors:"+day();
   await redis.hIncrBy(counterKey,field,1);
   await redis.expire(counterKey,RETENTION);
  }
 }catch{}
 const dedupKey=field+":"+safe.source;
 const now=Date.now();
 if((detailedRecordedAt.get(dedupKey)||0)+60000>now)return null;
 if(detailedRecordedAt.size>=512)detailedRecordedAt.clear();
 detailedRecordedAt.set(dedupKey,now);
 try{
  const event={id:randomUUID(),at:new Date().toISOString(),...safe};
  const sampleKey="spc9:errors:sample:"+day();
  await redis.lPush(sampleKey,JSON.stringify(event));
  await redis.lTrim(sampleKey,0,149);
  await redis.expire(sampleKey,RETENTION);
  return event.id;
 }catch{return null; /* Diagnostics must never change the caller outcome. */}
}
const facetList=(rows,key)=>{
 const totals=new Map();
 for(const row of rows)totals.set(row[key],(totals.get(row[key])||0)+row.count);
 return [...totals.entries()].map(([value,count])=>({value,count}))
  .sort((a,b)=>b.count-a.count||a.value.localeCompare(b.value)).slice(0,100);
};
/**
 * Read the detailed aggregate for the admin panel. `filters` may carry
 * exact section/app/kind/variant/code values (already validated by the
 * caller; anything malformed simply matches nothing). Facets are computed
 * over the unfiltered rows so the panel can always offer every value,
 * while rows/frequent/byApp/total/sample honour the filters.
 */
export async function readDetailedFailures(redis,days=7,filters={}){
 if(![1,7].includes(days))throw Error("INVALID_RANGE");
 const wanted={};
 for(const key of ["section","app","kind","variant","code"])
  if(typeof filters?.[key]==="string"&&filters[key])wanted[key]=filters[key];
 const matches=row=>Object.entries(wanted).every(([key,value])=>row[key]===value);
 const totals=new Map();
 if(typeof redis?.hGetAll==="function"){
  for(let i=0;i<days;i++){
   let values={};try{values=await redis.hGetAll("spc9:errors:"+day(i))||{};}catch{}
   for(const [field,raw] of Object.entries(values)){
    const parts=field.split(":");
    if(parts.length!==5)continue;
    const [section,app,kind,variant,code]=parts;
    if(!SECTION_SET.has(section)||!KIND_SET.has(kind)||
       safeSlug(app)!==app||safeSlug(variant)!==variant||
       !KNOWN_ERROR.test(code))continue;
    const count=Number(raw);if(!Number.isSafeInteger(count)||count<1)continue;
    totals.set(field,(totals.get(field)||0)+count);
   }
  }
 }
 const allRows=[...totals.entries()].map(([field,count])=>{
  const [section,app,kind,variant,code]=field.split(":");
  return {section,app,kind,variant,code,count};
 }).sort((a,b)=>b.count-a.count||detailedField(a).localeCompare(detailedField(b)));
 const rows=allRows.filter(matches);
 const byAppMap=new Map();
 for(const row of rows){
  const entry=byAppMap.get(row.app)||{app:row.app,count:0,codes:new Map()};
  entry.count+=row.count;
  entry.codes.set(row.code,(entry.codes.get(row.code)||0)+row.count);
  byAppMap.set(row.app,entry);
 }
 const total=rows.reduce((sum,row)=>sum+row.count,0);
 const byApp=[...byAppMap.values()].map(entry=>({app:entry.app,count:entry.count,
   share:total?Math.round(entry.count/total*1000)/10:0,
   topCode:[...entry.codes.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]))[0]?.[0]||null}))
  .sort((a,b)=>b.count-a.count||a.app.localeCompare(b.app)).slice(0,100);
 const sample=[];
 if(typeof redis?.lRange==="function"){
  const pages=await Promise.all(Array.from({length:days},
   (_,i)=>redis.lRange("spc9:errors:sample:"+day(i),0,149).catch(()=>[])));
  for(const page of pages)for(const raw of page||[]){
   try{
    const v=JSON.parse(raw);
    if(!v||typeof v.id!=="string"||typeof v.at!=="string")continue;
    const safe=sanitizeDetailedFailure(v);
    const event={id:v.id,at:v.at,...safe};
    if(matches(event))sample.push(event);
   }catch{}
  }
  sample.sort((a,b)=>b.at.localeCompare(a.at));
 }
 return {total,rows:rows.slice(0,100),frequent:rows.slice(0,10),byApp,
  facets:{sections:facetList(allRows,"section"),apps:facetList(allRows,"app"),
   kinds:facetList(allRows,"kind"),variants:facetList(allRows,"variant"),
   codes:facetList(allRows,"code")},
  sample:sample.slice(0,50),filters:wanted};
}
