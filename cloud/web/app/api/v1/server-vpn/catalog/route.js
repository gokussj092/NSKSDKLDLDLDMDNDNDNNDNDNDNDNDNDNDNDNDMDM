import {sealCatalog,validCatalogKey} from "../../../../../lib/catalog-envelope.mjs";
import {RECHECK_SECONDS,catalog,iconFor} from "../../../../../lib/server-vpn-catalog.mjs";
import {providerOverview} from "../../../../../lib/c12-provider-controls.mjs";
import {negotiatesExport,exportPolicy,projectedCatalogVersion,exportCatalog} from "../../../../../lib/compatible-export-policy.mjs";
import {validDifferential,differentialCatalog} from "../../../../../lib/catalog-differential.mjs";
import {specificError} from "../../../../../lib/error-codes.mjs";
export const runtime="nodejs";
export const dynamic="force-dynamic";
const reply=(body,status=200)=>Response.json(body,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
export async function POST(request) {
  let input;
  try {
    // 500 known icon hashes plus up to 500 known app hashes (differential)
    // fit in 96 KiB; the V2 transport body limit for operation 10 matches.
    if(Number(request.headers.get("content-length")||0)>98304) throw Error("body");
    input=await request.json();
    if(!input || typeof input!=="object" || Array.isArray(input) ||
       Object.keys(input).some(k=>k!=="knownVersion" && k!=="catalogKey" && k!=="knownIconSha256" && k!=="differential") ||
       (input.differential!==undefined && !validDifferential(input.differential)) ||
       (input.catalogKey!==undefined && !validCatalogKey(input.catalogKey)) ||
       (input.knownIconSha256!==undefined && (!Array.isArray(input.knownIconSha256) ||
         input.knownIconSha256.length>500 ||
         input.knownIconSha256.some(h=>typeof h!=="string" || !/^[0-9a-f]{64}$/.test(h)))) ||
       (input.knownVersion!==undefined && (!Number.isSafeInteger(input.knownVersion) || input.knownVersion<0))) throw Error("schema");
  }catch {return reply({error:{code:"INVALID_REQUEST"}},400);}
  try {
    const summary=await providerOverview(process.env,{syncCatalog:true});
    const policy=negotiatesExport(request)?await exportPolicy():null;
    const currentVersion=policy?projectedCatalogVersion(request,summary.catalogVersion,policy):summary.catalogVersion;
    // Differential requests bypass the version shortcut: a client on the
    // current version may still be missing icons/sections, and its hashes
    // decide what (if anything) is sent back in this single response.
    if(input.differential===undefined&&input.knownVersion===currentVersion)
      return replyFor({apiVersion:"v1",catalogVersion:currentVersion,recheckAfterSeconds:RECHECK_SECONDS,unchanged:true},input.catalogKey);
    const availability=Object.fromEntries(summary.providers.map(p=>[p.id,p.enabled]));
    const methodStates=Object.fromEntries((summary.methodStatuses||[])
      .map(({id,methodRevision,maintenance})=>[id,{methodRevision,maintenance}]));
    const result=catalog({availability,methodStates,version:currentVersion});
    if(summary.displayVersion!==null)result.displayVersion=summary.displayVersion;
    if(request.headers.get("x-spdecode-catalog-bundle")==="1"||input.differential!==undefined){
      // Differential bundle: clients that already hold hash-verified icons
      // declare them and only receive the missing ones. Absent field (every
      // shipped APK) keeps the complete bundle; count is always the number
      // of icons actually sent, totalCount the full catalog size.
      const known=new Set(input.knownIconSha256||[]);
      const icons=result.apps.flatMap(app=>{
        const icon=iconFor(app.id);
        if(known.has(icon.sha256))return [];
        return [{id:app.id,sha256:icon.sha256,mimeType:"image/png",contentBase64:icon.bytes.toString("base64")}];
      });
      result.iconBundle={version:1,count:icons.length,totalCount:result.apps.length,icons};
    }
    // Existing APKs reject unknown credential names. Keep their snapshot
    // valid while newer clients explicitly negotiate recipient identities.
    if(request.headers.get("x-spdecode-npv-identities")!=="1")
      result.formats=result.formats.map(entry=>({...entry,
        credentialFields:entry.credentialFields.filter(field=>field!=="recipientKey")}));
    const compatibleExports=policy?exportCatalog(request,policy):null;
    const full={...result,...(compatibleExports?{compatibleExports}:{}),unchanged:false};
    if(input.differential!==undefined)
      return replyFor(differentialCatalog(full,validDifferential(input.differential)),input.catalogKey);
    return replyFor(full,input.catalogKey);
  }catch(error){
    // Sanitized operator diagnostic: server-owned error enum only, never
    // request data, paths or exception text.
    const mapped=specificError(error);
    console.error("[spdecode-catalog] legacy status="+mapped.status+" reason="+mapped.code);
    return reply({error:{code:mapped.code}},mapped.status);
  }
}

function replyFor(body,key){return reply(key?sealCatalog(body,key,"catalog"):body);}
