/** C9 Android-only authenticated diagnostics. No public unauthenticated reporting. */
import {settings} from "./c3-config.mjs";
import {store,throttle} from "./c3-store.mjs";
import {requireSession} from "./c3-session.mjs";
import {enabled,notEnabled,boundedBody,failure} from "./c3-gateway.mjs";
import {recordIncident,recordOptInInstallation,recordClientCatalogDownloadFailure,
 recordDetailedFailure,DETAILED_SECTIONS,DETAILED_KINDS} from "./c9-diagnostics.mjs";
import {recordProblemOutcome} from "./c16-problem-observability.mjs";
const send=(value,status=200)=>Response.json(value,{status,headers:{"Cache-Control":"no-store"}});
const serviceIds=new Set(["files","httpInjector","serverVpn"]);
const errorCode=/^[A-Z][A-Z0-9_]{2,49}$/;
const formatCode=/^[a-z0-9][a-z0-9._-]{0,31}$/;
const versions=/^\d{1,3}(?:\.\d{1,3}){0,3}$/;
export async function diagnosticRequest(request,{storeProvider=store}={}){
 if(!enabled())return notEnabled();
 try{
  const redis=await storeProvider();
  const claims=await requireSession(redis,request,settings());
  if(!claims)return failure("UNAUTHORIZED",401);
  if(claims.rateLimited)return failure("RATE_LIMITED",429);
  // 32 KiB bounds the batched error queue (20 sanitized reports); every
  // other type keeps its exact-key schema below, so the larger bound
  // admits nothing new for legacy shapes.
  const payload=await boundedBody(request,32768);
  if(!payload||typeof payload!=="object"||Array.isArray(payload))return failure("INVALID_REQUEST",400);
  if(payload.type==="activity"){
   if(Object.keys(payload).sort().join(",")!=="consent,installationId,type"||
      payload.consent!==true||typeof payload.installationId!=="string"||
      !/^[0-9a-f]{32}$/.test(payload.installationId))return failure("INVALID_REQUEST",400);
   if(!await throttle(redis,"spc9:activity:"+claims.jti,3,3600))return failure("RATE_LIMITED",429);
   await recordOptInInstallation(redis,payload.installationId,settings().signingKey);
   return send({status:"ok",registered:true});
  }
  if(payload.type==="report"){
   if(Object.keys(payload).sort().join(",")!=="appVersion,code,format,service,type"||
      !serviceIds.has(payload.service)||typeof payload.code!=="string"||
      !errorCode.test(payload.code)||typeof payload.format!=="string"||
      !formatCode.test(payload.format)||typeof payload.appVersion!=="string"||
      !versions.test(payload.appVersion))return failure("INVALID_REQUEST",400);
   if(!await throttle(redis,"spc9:report:"+claims.jti,3,86400))return failure("RATE_LIMITED",429);
   const id=await recordIncident(redis,{service:payload.service,format:payload.format,
       code:payload.code,source:"user",appVersion:payload.appVersion});
   return send({status:"ok",reportId:id},201);
  }
  if(payload.type==="catalog-download"){
   const keys="appVersion,attempt,automatic,code,exception,previousCatalogVersion,privateDnsActive,privateDnsAdBlock,receivedBytes,sdk,stage,status,targetCatalogVersion,totalBytes,type,versionCode";
   if(Object.keys(payload).sort().join(",")!==keys||
      typeof payload.stage!=="string"||!/^[a-z-]{3,20}$/.test(payload.stage)||
      typeof payload.code!=="string"||!errorCode.test(payload.code)||
      !Number.isSafeInteger(payload.status)||payload.status<0||payload.status>599||
      typeof payload.exception!=="string"||!/^[A-Za-z][A-Za-z0-9_]{0,47}$/.test(payload.exception)||
      typeof payload.appVersion!=="string"||!versions.test(payload.appVersion)||
      !Number.isSafeInteger(payload.versionCode)||payload.versionCode<1||
      !Number.isSafeInteger(payload.sdk)||payload.sdk<19||payload.sdk>100||
      !Number.isSafeInteger(payload.receivedBytes)||payload.receivedBytes<0||
      !Number.isSafeInteger(payload.totalBytes)||payload.totalBytes<-1||
      !Number.isSafeInteger(payload.previousCatalogVersion)||payload.previousCatalogVersion<0||
      !Number.isSafeInteger(payload.targetCatalogVersion)||payload.targetCatalogVersion<0||
      typeof payload.automatic!=="boolean"||
      !Number.isSafeInteger(payload.attempt)||payload.attempt<0||payload.attempt>99||
      typeof payload.privateDnsActive!=="boolean"||
      typeof payload.privateDnsAdBlock!=="boolean")return failure("INVALID_REQUEST",400);
   if(!await throttle(redis,"spc9:catalog-report:"+claims.jti,30,86400))return failure("RATE_LIMITED",429);
   const id=await recordClientCatalogDownloadFailure(redis,{stage:payload.stage,code:payload.code,
       status:payload.status,exceptionClass:payload.exception,appVersion:payload.appVersion,
       versionCode:payload.versionCode,sdk:payload.sdk,receivedBytes:payload.receivedBytes,
       previousCatalogVersion:payload.previousCatalogVersion,
       targetCatalogVersion:payload.targetCatalogVersion,automatic:payload.automatic,
       attempt:payload.attempt,privateDnsActive:payload.privateDnsActive,
       privateDnsAdBlock:payload.privateDnsAdBlock});
   return send({status:"ok",reportId:id},201);
  }
  // One detailed failure (section/app/kind/variant/code enums only, never
  // file names, payloads or identities). Unknown values are rejected
  // instead of being stored, keeping aggregate cardinality bounded.
  const validDetailed=report=>{
   const slug=/^[a-z0-9][a-z0-9._-]{0,47}$/;
   return !!report&&typeof report==="object"&&!Array.isArray(report)&&
    report.type==="error"&&
    Object.keys(report).sort().join(",")==="app,appVersion,code,kind,sdk,section,type,variant,versionCode"&&
    DETAILED_SECTIONS.includes(report.section)&&
    DETAILED_KINDS.includes(report.kind)&&
    typeof report.app==="string"&&slug.test(report.app)&&
    typeof report.variant==="string"&&slug.test(report.variant)&&
    typeof report.code==="string"&&errorCode.test(report.code)&&
    typeof report.appVersion==="string"&&versions.test(report.appVersion)&&
    Number.isSafeInteger(report.versionCode)&&report.versionCode>=1&&
    Number.isSafeInteger(report.sdk)&&report.sdk>=19&&report.sdk<=100;
  };
  const recordDetailed=async report=>{
   const id=await recordDetailedFailure(redis,{section:report.section,app:report.app,
       kind:report.kind,variant:report.variant,code:report.code,source:"user",
       appVersion:report.appVersion,versionCode:report.versionCode,sdk:report.sdk});
   // C16: app-reported failures join the same cause grouping/state/
   // alert queue as worker failures (route archivo/texto/nube/vivo),
   // except decode failures the worker already recorded: those codes
   // come from the server, while client-only failures carry a local
   // prefix (CLOUD_/CATALOG_/OPERATION_/VALIDATION_/OUT_OF_/SAVE_/
   // EXPORT_/HISTORY_/FILE_/TEXT_/IMPORT_/UNSUPPORTED_FORMAT$/INVALID_CLOUD_/
   // DECODE_ERROR/APP_ERROR) or a non-decode kind. The detailed
   // aggregate above always records the app report either way.
   const clientOnly=/^(CLOUD_|CATALOG_|OPERATION_|VALIDATION_|OUT_OF_|SAVE_|EXPORT_|HISTORY_|FILE_|TEXT_|IMPORT_|UNSUPPORTED_FORMAT$|INVALID_CLOUD_|DECODE_ERROR$|APP_ERROR$)/
     .test(report.code)||["export","other","report"].includes(report.kind);
   if(clientOnly)try{await recordProblemOutcome(redis,{app:report.app,
     format:report.app,route:report.kind==="file"?"file":
      report.kind==="text"?"text":report.kind==="cloud"?"cloud":
      ["server-vpn","catalog","download"].includes(report.kind)?"live":"other",
     variant:report.variant,outcome:"failed",errorCode:report.code,
     appVersion:report.appVersion});}catch{}
   return id;
  };
  if(payload.type==="error"){
   if(!validDetailed(payload))return failure("INVALID_REQUEST",400);
   if(!await throttle(redis,"spc9:error-report:"+claims.jti,30,86400))return failure("RATE_LIMITED",429);
   const id=await recordDetailed(payload);
   return send({status:"ok",reportId:id},201);
  }
  if(payload.type==="error-batch"){
   // Batched queue flush: one request carries up to 20 sanitized reports
   // instead of one request per failure. Charged ONCE against the same
   // daily error-report throttle as a single report, so a backlog can
   // never rate-limit the user by itself. Any malformed entry rejects
   // the batch shape (the client then falls back to singles and drops
   // the poison entry there); nothing is recorded partially.
   if(Object.keys(payload).sort().join(",")!=="reports,type"||
      !Array.isArray(payload.reports)||payload.reports.length<1||
      payload.reports.length>20||!payload.reports.every(validDetailed))
    return failure("INVALID_REQUEST",400);
   if(!await throttle(redis,"spc9:error-report:"+claims.jti,30,86400))return failure("RATE_LIMITED",429);
   const reportIds=[];
   for(const report of payload.reports)reportIds.push(await recordDetailed(report));
   return send({status:"ok",accepted:reportIds.length,reportIds},201);
  }
  return failure("INVALID_REQUEST",400);
 }catch(error){
  if(error?.code==="INVALID_REQUEST"||error?.code==="INVALID_BASE64")return failure("INVALID_REQUEST",400);
  return failure("SERVICE_UNAVAILABLE",503);
 }
}
