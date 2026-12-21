import {adminSettings,authenticateAdmin} from "./c6-admin-auth.mjs";
import {opsStore,errorBaselines} from "./c6-ops-store.mjs";
import {readIncidents,installationStats,catalogDownloadStats,
 readDetailedFailures,DETAILED_SECTIONS,DETAILED_KINDS} from "./c9-diagnostics.mjs";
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
  if(!await authenticateAdmin(redis,request))return Response.json({status:"error",error:{code:"UNAUTHORIZED"}},{status:401});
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
  return Response.json({status:"ok",incidents,installations,catalogDownloads,detailedErrors,retentionDays:8},{headers:{"Cache-Control":"private, no-store"}});
 }catch{return Response.json({status:"error",error:{code:"SERVICE_UNAVAILABLE"}},{status:503});}
}
