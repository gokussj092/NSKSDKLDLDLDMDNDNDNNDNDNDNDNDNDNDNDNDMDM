import {chunksEnabled} from "./catalog-snapshots.mjs";
import {currentSnapshot} from "./catalog-chunk-api.mjs";
/** Short-lived HTTPS long-poll: Server VPN version only; no user account, FCM or identifiers. */
import {providerOverview} from "./c12-provider-controls.mjs";
import {boundedBody} from "./c3-gateway.mjs";
import {negotiatesExport,exportPolicy,projectedCatalogVersion} from "./compatible-export-policy.mjs";
export const WATCH_SECONDS=12;
export const MAX_OPEN_WATCHES=64;
let activeWatches=0;
const json=(value,status=200)=>Response.json(value,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
const pause=(ms,signal)=>new Promise(resolve=>{
 if(signal?.aborted){resolve();return;}
 const done=()=>{clearTimeout(timer);signal?.removeEventListener("abort",done);resolve();};
 const timer=setTimeout(done,ms);
 signal?.addEventListener("abort",done,{once:true});
});
const displayOf=value=>typeof value==="string"&&/^[1-9][0-9]{0,5}$/.test(value)?value:null;
// The long internal revision is only for comparison; displayVersion is the
// short edition (CAT n) the app may show. Never expose the revision as a label.
const normalize=value=>typeof value==="number"
 ?{catalogVersion:value,displayVersion:null}
 :{catalogVersion:value?.catalogVersion,
   displayVersion:displayOf(value?.displayVersion)===String(value?.catalogVersion)
     ?null:displayOf(value?.displayVersion)};
export async function catalogWatchRequest(request,{versionProvider=async()=> {
 if(chunksEnabled()){const core=(await currentSnapshot(request)).core;
  return {catalogVersion:core.catalogVersion,displayVersion:core.displayVersion??null};}
 const overview=await providerOverview(process.env,{syncCatalog:true});
 const base=overview.catalogVersion;
 return {catalogVersion:negotiatesExport(request)
   ?projectedCatalogVersion(request,base,await exportPolicy()):base,
  displayVersion:overview.displayVersion??null};
},wait=pause}={}){
 let knownVersion;
 try{
  if(request.method!=="POST"||
    request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase()!=="application/json"||
    Number(request.headers.get("content-length")||0)>256)return json({error:{code:"INVALID_REQUEST"}},400);
  const input=await boundedBody(request,256);
  if(!input||Array.isArray(input)||typeof input!=="object"||
    Object.keys(input).length!==1||!Number.isSafeInteger(input.knownVersion)||
    input.knownVersion<0||input.knownVersion>999999999)return json({error:{code:"INVALID_REQUEST"}},400);
  knownVersion=input.knownVersion;
 }catch{return json({error:{code:"INVALID_REQUEST"}},400);}
 // Capacity only limits *long-lived* watches, never lightweight version
 // checks. Return a fresh one-shot version when all watch slots are taken.
 // This avoids falsely blaming an unrelated user for global concurrency.
 if(activeWatches>=MAX_OPEN_WATCHES){
  try{
   const current=normalize(await versionProvider());
   return json({apiVersion:"v1",catalogVersion:current.catalogVersion,
    displayVersion:current.displayVersion,
    changed:current.catalogVersion>knownVersion,checkOnly:true,
    ...(chunksEnabled()?{catalogTransferProtocol:"catalog-chunks-v1"}:{})});
  }catch{return json({error:{code:"SERVICE_UNAVAILABLE"}},503);}
 }
 activeWatches++;
 try{
  const start=Date.now();
  let current=normalize(await versionProvider());
  while(current.catalogVersion<=knownVersion && Date.now()-start<WATCH_SECONDS*1000 && !request.signal?.aborted){
   await wait(1500,request.signal);
   if(request.signal?.aborted)break;
   current=normalize(await versionProvider());
  }
  return json({apiVersion:"v1",catalogVersion:current.catalogVersion,
   displayVersion:current.displayVersion,
   changed:current.catalogVersion>knownVersion,checkOnly:true,...(chunksEnabled()?{catalogTransferProtocol:"catalog-chunks-v1"}:{})});
 }catch{return json({error:{code:"SERVICE_UNAVAILABLE"}},503);}
 finally{activeWatches--;}
}
