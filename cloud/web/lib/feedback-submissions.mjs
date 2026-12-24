/** Phase 4. V2-authenticated, HPKE-protected voluntary feedback.
 * No file uploads, cookies, provider fetches or decoded configuration storage.
 */
import {createHash,randomUUID} from "node:crypto";
import {store,throttle} from "./c3-store.mjs";
import {boundRequestClaims} from "./v2-bound-request.mjs";
const MAX_ITEMS=500,TTL=90*24*3600,CATALOG_COOLDOWN=24*3600;
const ISSUE_IDS=new Set(["decode_failed","catalog_download","import_failed","export_failed","app_crash","cloud_access","other"]);
const CATEGORIES=new Set(["method","bug","suggestion","catalog"]);
const CATALOG_REASONS=new Set(["catalog_outdated","catalog_unavailable","catalog_not_downloading","catalog_no_response","catalog_empty_servers","catalog_corrupt_result","catalog_other"]);
const CATALOG_APP_ID=/^[a-z0-9][a-z0-9._-]{0,79}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const plain=s=>typeof s==="string" && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(s);
function publicLink(input){
  if(!plain(input)||input.length<9||input.length>1500)return null;
  try {
    const url=new URL(input);
    if(!["http:","https:"].includes(url.protocol)||url.username||url.password||url.hash)return null;
    const host=url.hostname.toLowerCase();
    if(!host.includes(".") || host.endsWith(".local") ||
       host==="localhost" || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) ||
       host.startsWith("[") || url.port) return null;
    return url.href;
  }catch{return null;}
}
export function validateFeedback(input){
  if(!input||typeof input!=="object"||Array.isArray(input))return null;
  const keys=Object.keys(input).sort().join(",");
  const catalogShape=keys==="appBuild,appLink,appVersion,catalogAppId,catalogVersion,category,description,issues,submissionId"||
    keys==="accountToken,appBuild,appLink,appVersion,catalogAppId,catalogVersion,category,description,issues,submissionId";
  if((keys!=="appBuild,appLink,appVersion,category,description,issues,submissionId"&&!catalogShape) ||
     !CATEGORIES.has(input.category) || !UUID.test(input.submissionId) ||
     !plain(input.appVersion)||!/^\d+\.\d+\.\d+$/.test(input.appVersion)||
     !Number.isInteger(input.appBuild)||input.appBuild<1||input.appBuild>100000 ||
     !plain(input.appLink)||input.appLink.length>1500||
     !plain(input.description)||input.description.length>2000 ||
     !Array.isArray(input.issues)||input.issues.length>ISSUE_IDS.size ||
     input.issues.some(x=>!ISSUE_IDS.has(x)&&!CATALOG_REASONS.has(x))||
     new Set(input.issues).size!==input.issues.length)return null;
  if(catalogShape!==(input.category==="catalog"))return null;
  if(input.category==="method"){
    if(!publicLink(input.appLink)||input.description.trim().length<10 ||input.issues.length)return null;
  }else if(input.category==="bug"){
    if(input.appLink||input.issues.length===0)return null; // Description intentionally optional
  }else if(input.category==="catalog"){
    // Catalog reports carry only the catalog app slug, one closed reason,
    // an optional short description and versions. No links, credentials,
    // decoded content or device identifiers are accepted.
    if(input.appLink||input.issues.length!==1||!CATALOG_REASONS.has(input.issues[0])||
       !plain(input.catalogAppId)||!CATALOG_APP_ID.test(input.catalogAppId)||
       !Number.isInteger(input.catalogVersion)||input.catalogVersion<0||input.catalogVersion>999999999||
       input.description.trim().length>500||
       (input.accountToken!==undefined&&(!plain(input.accountToken)||
         !/^[A-Za-z0-9._~+/=-]{16,4096}$/.test(input.accountToken)))||
       (input.issues[0]==="catalog_other"&&input.description.trim().length<3))return null;
  }else if(input.appLink||input.issues.length||input.description.trim().length<10)return null;
  return {
    category:input.category,
    appLink:input.category==="method"?publicLink(input.appLink):"",
    description:input.description.trim(),
    issues:["bug","catalog"].includes(input.category)?input.issues:[],
    appVersion:input.appVersion,appBuild:input.appBuild,
    ...(input.category==="catalog"?{catalogAppId:input.catalogAppId,
      catalogVersion:input.catalogVersion,
      ...(input.accountToken?{accountToken:input.accountToken}:{})}:{}),
  };
}
const lua=`local old=redis.call('GET',KEYS[1])
if old then return 'DUP:'..old end
if ARGV[5]=='1' then
  local wait=0
  for i=4,5 do
    local ttl=redis.call('TTL',KEYS[i])
    if ttl>wait then wait=ttl end
  end
  if wait>0 then return 'COOL:'..wait end
end
redis.call('SET',KEYS[1],ARGV[1],'EX',ARGV[3])
redis.call('SET',KEYS[3],ARGV[2],'EX',ARGV[3])
if ARGV[5]=='1' then
  redis.call('SET',KEYS[4],ARGV[1],'EX',ARGV[6])
  if KEYS[5]~=KEYS[4] then redis.call('SET',KEYS[5],ARGV[1],'EX',ARGV[6]) end
end
redis.call('LPUSH',KEYS[2],ARGV[1])
redis.call('LTRIM',KEYS[2],0,ARGV[4]-1)
redis.call('EXPIRE',KEYS[2],ARGV[3])
return 'OK:'..ARGV[1]`;
export async function persistFeedback(redis,claims,body,requestId,reporter={registered:false}){
  const {accountToken,...cleanBody}=body;
  const keyHash=createHash("sha256").update(claims.key+":"+requestId).digest("hex");
  const idKey="spfeedback:idempotency:"+keyHash;
  const previous=await redis.get(idKey);
  if(previous)return {requestId:previous,duplicate:true};
  const catalog=cleanBody.category==="catalog";
  // Catalog reports are limited per person and per app (24 h below), not by
  // the generic hourly feedback cap: reporting several different apps is
  // legitimate, repeating the same app is not.
  if(!catalog){
    const rate=createHash("sha256").update(claims.key).digest("hex");
    if(!await throttle(redis,"spfeedback:hour:"+rate,5,3600))return {rateLimited:true};
  }
  const id=randomUUID();
  const safeReporter=catalog?(reporter?.registered&&typeof reporter.accountId==="string"
    ?{registered:true,accountId:reporter.accountId.slice(0,128),
      username:typeof reporter.username==="string"?reporter.username.slice(0,80):"",
      displayName:typeof reporter.displayName==="string"?reporter.displayName.slice(0,80):""}
    :{registered:false}):undefined;
  const record={id,receivedAt:new Date().toISOString(),...cleanBody,
    ...(catalog?{reporter:safeReporter}:{})};
  const deviceKey="spfeedback:catalog24:device:"+
    createHash("sha256").update(claims.key).digest("hex")+":"+(cleanBody.catalogAppId||"");
  const accountKey=safeReporter?.registered
    ?"spfeedback:catalog24:account:"+
      createHash("sha256").update(safeReporter.accountId).digest("hex")+":"+(cleanBody.catalogAppId||"")
    :deviceKey;
  const accepted=await redis.eval(lua,{
    keys:[idKey,"spfeedback:pending","spfeedback:record:"+id,deviceKey,accountKey],
    arguments:[id,JSON.stringify(record),String(TTL),String(MAX_ITEMS),
      catalog?"1":"0",String(CATALOG_COOLDOWN)]
  });
  const text=String(accepted);
  if(text.startsWith("COOL:"))
    return {cooldown:true,retryAfterSeconds:Math.max(1,Number(text.slice(5))||CATALOG_COOLDOWN)};
  if(text.startsWith("DUP:"))return {requestId:text.slice(4),duplicate:true};
  return {requestId:text.startsWith("OK:")?text.slice(3):text,duplicate:false};
}
async function resolveReporter(accountToken,options={}){
  if(!accountToken)return {registered:false};
  try{
    const authenticate=options.authenticate||(async value=>{
      const {requireAccount}=await import("./commerce/auth.mjs");
      const session=await requireAccount(
        {headers:new Headers({authorization:"Bearer "+value})});
      return session?.user||null;
    });
    const user=await authenticate(accountToken);
    const accountId=typeof user==="string"?user:user?.id;
    if(typeof accountId!=="string"||!accountId)return {registered:false};
    let username="";
    try{
      const db=options.db||(await import("./commerce/db.mjs")).database();
      const row=(await db.query(
        "SELECT username FROM spdecode_shop.profiles WHERE account_id=$1 LIMIT 1",
        [accountId])).rows[0];
      if(typeof row?.username==="string")username=row.username;
    }catch{/* Display name still identifies the reporter. */}
    return {registered:true,accountId,username,
      displayName:typeof user?.name==="string"?user.name:""};
  }catch{return {registered:false};}
}
const reply=(body,status)=>Response.json(body,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
export async function feedbackRequest(request,{storeProvider=store,...options}={}){
  // Called solely by the V2 transport after its HPKE, session, PoP and
  // Play Integrity checks. Direct /api/v1/feedback callers have no binding.
  const claims=boundRequestClaims(request);
  if(!claims?.key || request.method!=="POST")return reply({error:{code:"UNAUTHORIZED"}},401);
  try{
    const raw=await request.text();
    if(Buffer.byteLength(raw,"utf8")>16384)return reply({error:{code:"INPUT_TOO_LARGE"}},413);
    const input=JSON.parse(raw);
    const normalized=validateFeedback(input);
    if(!normalized)return reply({error:{code:"INVALID_REQUEST"}},400);
    const redis=await storeProvider();
    const reporter=normalized.category==="catalog"
      ?await resolveReporter(normalized.accountToken,options):undefined;
    const result=await persistFeedback(redis,claims,normalized,input.submissionId,reporter);
    if(result.cooldown)return reply({error:{code:"CATALOG_REPORT_COOLDOWN",
      retryAfterSeconds:result.retryAfterSeconds}},429);
    if(result.rateLimited)return reply({error:{code:"RATE_LIMITED"}},429);
    return reply({status:"received",requestId:result.requestId},202);
  }catch{return reply({error:{code:"SERVICE_UNAVAILABLE"}},503);}
}
