import {adminSettings,authenticateAdmin,validMutation} from "./c6-admin-auth.mjs";
import {errorsReadAccess} from "./commerce/staff.mjs";
import {opsStore,errorBaselines} from "./c6-ops-store.mjs";
import {readIncidents,installationStats,catalogDownloadStats,
 readDetailedFailures,DETAILED_SECTIONS,DETAILED_KINDS} from "./c9-diagnostics.mjs";
import {readProblemObservability,setProblemState,linkSupportThread,
 unlinkSupportThread,markDeployment} from "./c16-problem-observability.mjs";
const SLUG=/^[a-z0-9][a-z0-9._-]{0,47}$/;
const ERROR_CODE=/^[A-Z][A-Z0-9_]{2,49}$/;
// Exact-match filters for the detailed error aggregate. Every value is
// validated against the same allowlists used when recording, so a filter
// can never become an arbitrary Redis key or an unbounded scan.
function detailedFilters(url){
 const filters={};
 for(const key of ["section","app","kind","variant","code"]){
  const value=url.searchParams.get(key);
  if(value===null)continue;
  const valid=key==="section"?DETAILED_SECTIONS.includes(value):
   key==="kind"?DETAILED_KINDS.includes(value):
   key==="code"?ERROR_CODE.test(value):SLUG.test(value);
  if(!valid)return null;
  filters[key]=value;
 }
 return filters;
}
export async function adminDiagnosticsRequest(request,{storeProvider=opsStore}={}){
 if(!adminSettings().enabled)return Response.json({status:"error",error:{code:"ADMIN_DISABLED"}},{status:503});
 try{
  const redis=await storeProvider();
  const access=await errorsReadAccess(request,{redis});
  if(!access.principal)return Response.json({status:"error",
   error:{code:access.status===403?"FORBIDDEN":"UNAUTHORIZED"}},{status:access.status});
  const url=new URL(request.url);
  const allowed=new Set(["days","section","app","kind","variant","code"]);
  const keys=[...url.searchParams.keys()];
  const filters=detailedFilters(url);
  if(keys.some(k=>!allowed.has(k))||new Set(keys).size!==keys.length||
     !["1","7"].includes(url.searchParams.get("days")||"7")||filters===null)
   return Response.json({status:"error",error:{code:"INVALID_REQUEST"}},{status:400});
  const days=Number(url.searchParams.get("days")||"7");
  const [baselines,installations]=await Promise.all([errorBaselines(redis),installationStats(redis)]);
  const incidents=await readIncidents(redis,days,baselines);
  const catalogDownloads=await catalogDownloadStats(redis,days);
  const detailedErrors=await readDetailedFailures(redis,days,filters);
  // C16 problem observability: cause grouping + state, success rate by
  // app/route/version, deployment before/after, safe samples, partial
  // sealed fields by usage, live origin health, alert queue (Tijuana
  // window, queued only), masked support links, top-10 impact.
  const observability=await readProblemObservability(redis,days);
  return Response.json({status:"ok",incidents,installations,catalogDownloads,detailedErrors,observability,retentionDays:8,canWriteErrors:access.principal.owner===true},{headers:{"Cache-Control":"private, no-store"}});
 }catch{return Response.json({status:"error",error:{code:"SERVICE_UNAVAILABLE"}},{status:503});}
}

const ACTION_KEYS={
 "problem-state":["action","problemId","state","commit","note"],
 "support-link":["action","threadId","problemId"],
 "support-unlink":["action","threadId"],
 "deployment":["action","version","commit","note"],
};
/** CSRF-protected admin actions for C16 (state, support link, deploy mark). */
export async function adminDiagnosticsActionRequest(request,{storeProvider=opsStore}={}){
 const cfg=adminSettings();
 if(!cfg.enabled)return Response.json({status:"error",error:{code:"ADMIN_DISABLED"}},{status:503});
 if(!validMutation(request,cfg))
  return Response.json({status:"error",error:{code:"CSRF_REJECTED"}},{status:403});
 try{
  const redis=await storeProvider();
  if(!await authenticateAdmin(redis,request))
   return Response.json({status:"error",error:{code:"UNAUTHORIZED"}},{status:401});
  const indicated=request.headers.get("content-length");
  if(indicated&&(!/^\d+$/.test(indicated)||Number(indicated)>2048))
   return Response.json({status:"error",error:{code:"INVALID_REQUEST"}},{status:400});
  const body=await request.json().catch(()=>null);
  const keys=body&&typeof body==="object"&&!Array.isArray(body)
   ?ACTION_KEYS[body.action]:null;
  if(!keys||Object.keys(body).some(k=>!keys.includes(k)))
   return Response.json({status:"error",error:{code:"INVALID_REQUEST"}},{status:400});
  let result;
  if(body.action==="problem-state")result={problem:await setProblemState(redis,body)};
  else if(body.action==="support-link")result={link:await linkSupportThread(redis,body)};
  else if(body.action==="support-unlink")result={link:await unlinkSupportThread(redis,body)};
  else result={deployment:await markDeployment(redis,body)};
  return Response.json({status:"ok",...result},
   {headers:{"Cache-Control":"private, no-store"}});
 }catch(error){
  const code=error?.message;
  if(["INVALID_PROBLEM_STATE","INVALID_COMMIT","INVALID_SUPPORT_LINK",
      "INVALID_VERSION"].includes(code))
   return Response.json({status:"error",error:{code}},{status:400});
  if(code==="PROBLEM_NOT_FOUND")
   return Response.json({status:"error",error:{code}},{status:404});
  return Response.json({status:"error",error:{code:"SERVICE_UNAVAILABLE"}},{status:503});
 }
}
