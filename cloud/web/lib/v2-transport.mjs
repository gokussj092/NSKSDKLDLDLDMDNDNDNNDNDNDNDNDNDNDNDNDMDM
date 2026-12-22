import { raspActions, decideRasp, recordRasp } from "./rasp-policy.mjs";
import { notificationFeedRequest } from "./app-notifications.mjs";
import { randomBytes, randomUUID } from "node:crypto";
import { limits } from "./c3-config.mjs";
import { v2Settings } from "./v2-config.mjs";
import {v2PlayPolicyStatus} from "./v2-play-policy.mjs";
import {v2DevicePolicyStatus} from "./v2-device-admission-policy.mjs";
import {recordAdmission,playSignals} from "./v2-admission-diagnostics.mjs";
import {recordCatalogDownloadFailure} from "./c9-diagnostics.mjs";
import {v2PolicyStatus} from "./v2-availability-policy.mjs";
import { store, ipKey, throttle } from "./c3-store.mjs";
import { sign, verifySignature } from "./c3-session.mjs";
import { decodePlayToken, checkIntegrityVerdict, integrityVerdictReason } from "./c3-integrity.mjs";
import { integrityNonce, publicKey, verifyProof, sha256 } from "./v2-proof.mjs";
import { bindVerifiedRequest } from "./v2-bound-request.mjs";
import { maintenanceEnabled } from "./c6-ops-store.mjs";
import { jsonReply } from "./responses.mjs";
import { routes,metadata,bodyLimit,rateClass,unmetered } from "./v2-routes.mjs";
import { specificError } from "./error-codes.mjs";
import { attestationChallenge,keyId,registeredKey,rememberKey,verifyHardware } from "./device-security.mjs";
import { validBoundClaims,acceptBoundProof } from "./bound-auth.mjs";
import { actionChallenge,verifyAction } from "./action-integrity.mjs";
import { openHpkeRequest, unpackHpkeBody, sealHpkeReply, isHpkeEnabled, requiresHpke, HPKE_MAX_BYTES } from "./v2-hpke.mjs";

const fail=(code,status)=>jsonReply({error:{code}},status);
const record=value=>value && typeof value==="object" && !Array.isArray(value);
const audience="spdecode-android-v2";
// Fixed, sanitized diagnostic vocabulary; no key IDs, request bodies,
// bearer tokens, IPs, reference IDs, headers or HPKE bytes are ever logged.
// This distinguishes real key mismatch from generic malformed requests.
export function classifyHpkeFailure(error) {
  const reason=error?.message;
  if(reason==="HPKE_UNKNOWN_KEY")return "CLIENT_PIN_MISMATCH";
  if(reason==="HPKE_UNCONFIGURED"||reason==="HPKE_KEYRING_INVALID")return "KEYRING_CONFIGURATION";
  if(reason==="HPKE_INVALID")return "INVALID_ENVELOPE";
  if(reason==="INPUT_TOO_LARGE")return "WIRE_TOO_LARGE";
  if(reason==="HPKE_REPLY_TOO_LARGE")return "REPLY_TOO_LARGE";
  if(reason==="HPKE_REPLY_INVALID")return "REPLY_AUTH_ERROR";
  return "OTHER";
}
const hpkeOperatorLogAt=new Map();
function recordSafeHpkeFailure(op,stage,error){
  // Limit each process to one diagnostic per class and operation per minute.
  const category=classifyHpkeFailure(error),key=op+":"+stage+":"+category,now=Date.now();
  if((hpkeOperatorLogAt.get(key)||0)+60000>now)return;
  if(hpkeOperatorLogAt.size>=128)hpkeOperatorLogAt.clear();
  hpkeOperatorLogAt.set(key,now);
  console.error("[spdecode-hpke] op="+op+" stage="+stage+" reason="+category);
}
// Bootstrap diagnostics are bounded enums only; never log submitted
// keys, challenge IDs, nonce/proof bytes, IPs, Play tokens, or device identity.
const admissionLogAt=new Map();
function recordAdmissionStage(op,reason) {
  const key=op+":"+reason,now=Date.now();
  if((admissionLogAt.get(key)||0)+60000>now)return;
  if(admissionLogAt.size>=32)admissionLogAt.clear();
  admissionLogAt.set(key,now);
  console.error("[spdecode-hpke] op="+op+" stage=admission reason="+reason);
}
// A syntactically valid HPKE request may still fail inside the V1 route
// validator. Only record canonical server-owned error enums for HTTP 400/422.
const safeServerErrors=new Set(["INVALID_REQUEST","INVALID_REFERENCE","INVALID_INPUT",
  "INVALID_BASE64","USER_CONSENT_REQUIRED","UNSUPPORTED_FORMAT","UNSUPPORTED_VERSION",
  "REMOTE_RESPONSE_INVALID","REMOTE_INTEGRITY_FAILED"]);
async function recordSafeHpkeRejection(op,response){
  if(response.status!==400&&response.status!==422)return;
  let category="OTHER";
  try{
    const parsed=await response.clone().json();
    const code=parsed?.error?.code;
    if(safeServerErrors.has(code))category=code;
  }catch{}
  const key="dispatch:"+op+":"+response.status+":"+category,now=Date.now();
  if((hpkeOperatorLogAt.get(key)||0)+60000>now)return;
  if(hpkeOperatorLogAt.size>=128)hpkeOperatorLogAt.clear();
  hpkeOperatorLogAt.set(key,now);
  console.error("[spdecode-hpke] op="+op+" stage=dispatch status="+response.status+" reason="+category);
}
// Public protocol IDs, never caller-supplied executable routes.

async function readBytes(request,max) {
  if(request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase()!=="application/json" ||
     !request.body || request.headers.has("content-encoding"))throw Error("INVALID_REQUEST");
  const length=request.headers.get("content-length");
  if(length && (!/^\d+$/.test(length)||Number(length)>max))throw Error("INPUT_TOO_LARGE");
  const reader=request.body.getReader(),parts=[];let size=0;
  try {
    for(;;) {
      const {done,value}=await reader.read();if(done)break;
      size+=value.length;
      if(size>max){await reader.cancel();throw Error("INPUT_TOO_LARGE");}
      parts.push(Buffer.from(value));
    }
  } finally {reader.releaseLock();}
  const bytes=Buffer.concat(parts);
  try{JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));}
  catch{throw Error("INVALID_REQUEST");}
  return bytes;
}
async function dispatch(operation,request) {
  if(operation===17)return notificationFeedRequest(request);
  // App analysis (ops 25-30) is handled by its own gateway, like apk-qa:
  // the V2 transport never proxies it to a V1 route (none exists anymore).
  if(operation>=25&&operation<=30){
    const {appAnalysisRequest}=await import("../lib/app-analysis-v2.mjs");
    return appAnalysisRequest(request,operation);
  }
  // Op 31: server-linked ads impression report. Bound claims only, like
  // app analysis; it never spends decode quota (metadata rate class).
  if(operation===31){
    const {adsReportRequest}=await import("../lib/commerce/ads-policy.mjs");
    return adsReportRequest(request);
  }
  // Explicit imports let Next trace standalone dependencies.
  const handlers={
    4:()=>import("../app/api/v1/npvs/identity/route.js"),
    5:()=>import("../app/api/v1/decode/file/route.js"),
    6:()=>import("../app/api/v1/decode/text/route.js"),
    7:()=>import("../app/api/v1/decode/import/cloud/route.js"),
    8:()=>import("../app/api/v1/decode/import/http-custom/route.js"),
    9:()=>import("../app/api/v1/decode/import/catalog/remote/route.js"),
    10:()=>import("../app/api/v1/server-vpn/catalog/route.js"),
    11:()=>import("../app/api/v1/server-vpn/icon/route.js"),
    12:()=>import("../app/api/v1/server-vpn/decode/route.js"),
    13:()=>import("../app/api/v1/server-vpn/watch/route.js"),
    14:()=>import("../app/api/v1/whats-new/route.js"),
    15:()=>import("../app/api/v1/telemetry/route.js"),
    18:()=>import("../app/api/v1/feedback/route.js"),
    19:()=>import("../app/api/v1/server-vpn/manifest/route.js"),
    20:()=>import("../app/api/v1/server-vpn/chunk/route.js"),
    21:()=>import("../app/api/v1/apk-qa/start/route.js"),
    22:()=>import("../app/api/v1/apk-qa/chunk/route.js"),
    23:()=>import("../app/api/v1/apk-qa/finish/route.js"),
    24:()=>import("../app/api/v1/apk-qa/result/route.js"),
  };
  return (await handlers[operation]()).POST(request);
}
async function jsonTransportCore(request,options={}) {
  // Check both server-controlled policies before processing even a bootstrap request.
  let availability,playPolicy,devicePolicy;
  try{
    [availability,playPolicy,devicePolicy]=await Promise.all([
      (options.availabilityPolicyLoader||v2PolicyStatus)(),
      (options.playPolicyLoader||v2PlayPolicyStatus)(),
      (options.devicePolicyLoader||v2DevicePolicyStatus)()
    ]);
  }catch{return fail("SERVICE_UNAVAILABLE",503);}
  if(!availability.enabled)return fail("V2_API_DISABLED",410);
  const cfg={...v2Settings(options.env||process.env,{playIntegrityRequired:playPolicy.integrityRequired,playPolicy:playPolicy.version===2?playPolicy:null}),
    deviceRevision:devicePolicy.revision};
  if(!cfg.configured)return fail("SERVICE_UNAVAILABLE",503);
  const url=new URL(request.url),header=request.headers.get("x-sp-operation")||"";
  if(request.method!=="POST" || url.search || !/^(1|2|[4-9]|1[0-9]|2[0-9]|3[01])$/.test(header))
    return fail("INVALID_REQUEST",400); // No QA/beta or arbitrary proxy.
  const op=Number(header);
  const diag=options.catalogDiag||null;
  if(diag){diag.op=op;diag.stage="admission";}
  try {
    const redis=await (options.storeProvider||store)();
    // Op 31 ads reports are unrestricted: even maintenance must not drop
    // an impression report (auth/PoP/HPKE below still apply).
    if(!unmetered.has(op)&&await maintenanceEnabled(redis))return fail("SERVICE_UNAVAILABLE",503);
    const ip=ipKey(request);
    // Carrier CGNAT shares public IPs across unrelated customers. Keep a high
    // edge safety ceiling in independent namespaces: catalog polling never
    // counts against decoder traffic or session admission.
    const traffic=rateClass(op);
    const ceiling=traffic==="metadata"?6000:traffic==="admission"?900:
      traffic==="upload"?1200:traffic==="analysis"?720:600;
    // Op 31 ("ads") has no edge ceiling at all and consumes no counter.
    if(traffic!=="ads"&&!await throttle(redis,"spc2:edge:v3:"+traffic+":"+ip,ceiling,60))
      return fail("RATE_LIMITED",429);
    let bearer="",claims;
    // Reject anonymous/expired callers before buffering their large payload.
    if(op>=4) {
      const authorization=request.headers.get("authorization")||"";
      if(!authorization.startsWith("Bearer "))return fail("UNAUTHORIZED",401);
      bearer=authorization.slice(7);claims=verifySignature(bearer,cfg.signingKey,undefined,audience);
      if(diag&&claims){diag.versionCode=claims.versionCode;diag.sdk=claims.sdk;}
      if(!await validBoundClaims(redis,claims,cfg))return fail("UNAUTHORIZED",401);
      if(claims.hpke===true && !options.hpkeWireBytes)
        return fail("ENCRYPTED_TRANSPORT_REQUIRED",426);
    }
    const bytes=await readBytes(request,bodyLimit(op));
    if(op===1) {
      if(!await throttle(redis,"spc2:challenge-rate:"+ip,240,900))return fail("RATE_LIMITED",429);
      if(!await throttle(redis,"spsec:challenge:global",300,60))return fail("RATE_LIMITED",429);
      const body=JSON.parse(bytes);
      if(!record(body) || Object.keys(body).join(",")!=="publicKey" || !publicKey(body.publicKey)) {
        recordAdmissionStage(1,"CHALLENGE_SCHEMA");
        return fail("INVALID_REQUEST",400);
      }
      const proofNonce=verifyProof(request,op,options.hpkeWireBytes||bytes,"",body.publicKey);
      if(!proofNonce) {
        recordAdmissionStage(1,"CHALLENGE_PROOF");
        return fail("INVALID_REQUEST",400);
      }
      const keyId=sha256(body.publicKey);
      if(!await throttle(redis,"spc2:key-admission:"+keyId,20,900))return fail("RATE_LIMITED",429);
      // Proof timestamps are not clock-checked anymore; remember the
      // single-use bootstrap nonce well past the 120s challenge lifetime.
      if(await redis.set("spc2:bootstrap:"+keyId+":"+sha256(proofNonce),"1",{EX:3600,NX:true})!=="OK") {
        recordAdmissionStage(1,"CHALLENGE_REPLAY");
        return fail("INVALID_REQUEST",400);
      }
      const challengeId=randomUUID(),nonce=randomBytes(32).toString("base64url");
      const registered=await registeredKey(redis,body.publicKey,cfg);
      // A beta session must have a hardware-verified app version and signing identity.
      // Previously registered strict-mode keys without version evidence re-enroll.
      const hardwareNeeded=cfg.requireHardware&&!registered;
      // No IP binding (owner decision 2026-12-22): the challenge is bound to
      // the device key, the single-use nonce and the server-clock expiry.
      // Free-internet VPN / CGNAT address rotation must not reject it.
      const value={nonce,publicKey:body.publicKey,created:Date.now(),hardwareNeeded,
        transportRevision:request.headers.get("x-spdecode-transport")==="2"?2:1,
        hpke:Boolean(options.hpkeWireBytes)};
      if(await redis.set("spc2:challenge:"+challengeId,JSON.stringify(value),{EX:120,NX:true})!=="OK")
        return fail("SERVICE_UNAVAILABLE",503);
       return jsonReply({apiVersion:"v2",challengeId,nonce,expiresIn:120,integrityRequired:cfg.playIntegrityRequired,
         integrityRequested:cfg.playIntegrityRequested&&Boolean(cfg.account),playMode:cfg.playMode,
        keyAttestationRequired:hardwareNeeded,hardwareLevel:cfg.hardwareLevel,
        ...(hardwareNeeded?{attestationChallenge:attestationChallenge(nonce,challengeId,body.publicKey)}:{})},201);
    }
    if(op===2) {
      if(!await throttle(redis,"spc2:admission-rate:"+ip,240,900))return fail("RATE_LIMITED",429);
      const body=JSON.parse(bytes);
      // Android 1.1.29 shipped with optional installer/version metadata on
      // signed SESSION requests. Previous exact-key comparison rejected those
      // legitimate logins with HTTP 400. Explicitly permit bounded fields for
      // already installed APKs, but NEVER use these caller-supplied values for
      // access policy: Play and hardware attestation remain authoritative.
      const sessionAllowed=new Set(["challengeId","integrityToken","publicKey",
        "certificateChain","versionName","versionCode","installerPackage"]);
      const keys=record(body)?Object.keys(body):[];
      const hardwarePair=Object.hasOwn(body||{},"publicKey")===
        Object.hasOwn(body||{},"certificateChain");
      const versionPair=Object.hasOwn(body||{},"versionName")===
        Object.hasOwn(body||{},"versionCode");
      if(!record(body) || keys.some(key=>!sessionAllowed.has(key)) ||
         !Object.hasOwn(body,"challengeId") || !Object.hasOwn(body,"integrityToken") ||
         !hardwarePair || !versionPair ||
         (Object.hasOwn(body,"versionName") &&
           (typeof body.versionName!=="string" ||
            !/^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/.test(body.versionName) ||
            !Number.isSafeInteger(body.versionCode) || body.versionCode<1 ||
            body.versionCode>2147483647)) ||
         (Object.hasOwn(body,"installerPackage") &&
           (typeof body.installerPackage!=="string" ||
            !/^[A-Za-z0-9._]{1,255}$/.test(body.installerPackage))) ||
         !/^[0-9a-f-]{36}$/.test(body.challengeId) || typeof body.integrityToken!=="string" ||
         (body.integrityToken.length>16384 || (body.integrityToken!==""&&body.integrityToken.length<80) ||
          (cfg.playIntegrityRequired&&body.integrityToken===""))) {
        recordAdmissionStage(2,"SESSION_SCHEMA");
        return fail("INVALID_REQUEST",400);
      }
      if(diag){diag.appVersion=body.versionName;diag.versionCode=body.versionCode;}
      const raw=await redis.getDel("spc2:challenge:"+body.challengeId);
      if(!raw)return fail("EXPIRED_CHALLENGE",401);
      const challenge=JSON.parse(raw);
      const sessionKey=challenge.hardwareNeeded?body.publicKey:challenge.publicKey;
      if(Boolean(challenge.hpke)!==Boolean(options.hpkeWireBytes) ||
         Date.now()-challenge.created>120000 || challenge.created>Date.now()+5000 ||
         !verifyProof(request,op,options.hpkeWireBytes||bytes,"",sessionKey))return fail("INTEGRITY_REJECTED",403);
      if(!challenge.hardwareNeeded&&(body.publicKey!==undefined||body.certificateChain!==undefined)) {
        recordAdmissionStage(2,"UNEXPECTED_ATTESTATION_FIELDS");
        return fail("INVALID_REQUEST",400);
      }
      const nonce=integrityNonce(challenge.nonce,body.challengeId,sessionKey);
      // Injection is server-test only. HTTP callers never provide verdict JSON.
       let verdict=null;
       if(body.integrityToken!==""&&cfg.playMode!=="off"){
         try{verdict=await (options.decodeIntegrity||decodePlayToken)(body.integrityToken,cfg);}
         catch{
           await recordAdmission(redis,"SESSION","UNAVAILABLE","PLAY_UNAVAILABLE");
           if(cfg.playIntegrityRequired)return fail("INTEGRITY_UNAVAILABLE",503);
         }
       }
       const playReason=verdict===null?"PLAY_NOT_PROVIDED":integrityVerdictReason(verdict,{...cfg,nonce});
       if(diag){diag.sdk=playSignals(verdict).sdk;if(playReason)diag.detail=playReason;}
       const playValid=playReason===null;
       if(cfg.playIntegrityRequired&&!playValid){
         await recordAdmission(redis,"SESSION","OBSERVED",playReason,playSignals(verdict));
         return fail("PLAY_POLICY_REJECTED",403);
       }
       if(!cfg.playIntegrityRequired)await recordAdmission(redis,"SESSION","OBSERVED",
         cfg.playMode==="off"?"PLAY_DISABLED":verdict?(playValid?"PLAY_VALID":playReason):"PLAY_NOT_PROVIDED",playSignals(verdict));
      let hardware=await registeredKey(redis,sessionKey,cfg);
      let hardwareFallback=false;
      if(challenge.hardwareNeeded) {
        // Enrollment attempts stay rate-limited as abuse protection, but the
        // ceilings are sized for shared carrier/VPN addresses and for
        // exception users who re-enroll on every session.
        if(!await throttle(redis,"spsec:enroll-ip:"+ip,60,3600) ||
           !await throttle(redis,"spsec:enroll-global",600,3600))return fail("RATE_LIMITED",429);
        const result=await (options.verifyHardware||verifyHardware)(body.certificateChain,
          attestationChallenge(challenge.nonce,body.challengeId,challenge.publicKey),sessionKey,cfg);
        const hardwareOk=result?.valid===true && result.publicKey===sessionKey &&
           ["tee","strongbox"].includes(result.level) &&
           !(cfg.hardwareLevel==="strongbox"&&result.level!=="strongbox") &&
           !(!cfg.playIntegrityRequired&&(!Number.isSafeInteger(result.versionCode)||
              result.versionCode<cfg.minimumVersionCode)) &&
           await rememberKey(redis,sessionKey,result.level,cfg,result.versionCode);
        if(hardwareOk) {
          hardware=await registeredKey(redis,sessionKey,cfg);
        } else if(playValid && !await redis.get("spsec:revoked:"+keyId(sessionKey))) {
          // Owner exception (2026-12-22): root, modified ROM, unlocked
          // bootloader or a revoked/suspended attestation certificate must
          // not reject the session when this very request carries a Play
          // Integrity token Google verified for this single-use challenge
          // (genuine Play-recognized app, expected package/signer/version).
          // The session is admitted as if hardware had passed, marked with
          // signed fallback claims; a revoked key is never rescued.
          hardwareFallback=true;
          await recordAdmission(redis,"SESSION","OBSERVED","HARDWARE_PLAY_FALLBACK",playSignals(verdict));
          if(diag)diag.detail="HARDWARE_PLAY_FALLBACK";
        } else {
          await recordAdmission(redis,"SESSION","OBSERVED","HARDWARE_ATTESTATION");
          if(diag)diag.detail="HARDWARE_ATTESTATION";
          return fail("ATTESTATION_REJECTED",403);
        }
      }
      if(cfg.requireHardware&&!hardware&&!hardwareFallback)return fail("INTEGRITY_REJECTED",403);
      // In beta, the hardware verifier attests the package, version and signing cert;
      // neither a caller-provided version nor a self-declared signature is accepted.
      // The Play exception takes package/version/signer from Google's verdict.
      if(!cfg.playIntegrityRequired && !hardwareFallback && (!hardware || !Number.isSafeInteger(hardware.versionCode) ||
         hardware.versionCode<cfg.minimumVersionCode))return fail("INTEGRITY_REJECTED",403);
      const app=verdict?.tokenPayloadExternal?.appIntegrity;
      const now=Math.floor(Date.now()/1000),jti=randomUUID();
       const sessionSeconds=challenge.transportRevision===2?(cfg.sessionSeconds||1800):Math.min(300,cfg.sessionSeconds||300);
       const claims={iss:"spdecode-cloud",aud:audience,scope:"decode",iat:now,exp:now+sessionSeconds,jti,
         policyRevision:cfg.policyRevision,deviceRevision:cfg.deviceRevision,
        key:sessionKey,hardware:!!hardware,hpke:Boolean(options.hpkeWireBytes),
        ...(hardwareFallback?{hardwareFallback:"play-integrity"}:{}),
        playIntegrityVerified:cfg.playIntegrityRequired||playValid,
        versionCode:(cfg.playIntegrityRequired||hardwareFallback)?Number(app.versionCode):hardware.versionCode,
        sdk:playSignals(verdict).sdk,
        certificates:(cfg.playIntegrityRequired||hardwareFallback)?
          app.certificateSha256Digest.map(x=>Buffer.from(x,"base64url").toString("hex")):
          cfg.certificateDigests.slice(),epoch:cfg.epoch};
       if(await redis.set("spc2:session:"+jti,"1",{EX:sessionSeconds,NX:true})!=="OK")return fail("SERVICE_UNAVAILABLE",503);
       return jsonReply({apiVersion:"v2",accessToken:sign(claims,cfg.signingKey),tokenType:"Bearer",expiresIn:sessionSeconds,
        actionIntegrityRequired:cfg.requireAction,
         actionIntegrityProtocol:"inline-v2",cloudProjectNumber:cfg.cloudProjectNumber,
        raspEnforce:cfg.rasp.mode==="enforce"&&claims.versionCode>=cfg.rasp.minVersion},201);
    }
    if([10,11].includes(op) && claims.versionCode>=35 && !publicKey(JSON.parse(bytes).catalogKey))
      return fail("INVALID_REQUEST",400);
    const authorized=await acceptBoundProof(redis,request,op,bytes,bearer,claims,options.hpkeWireBytes||bytes);
    if(!authorized)return fail("UNAUTHORIZED",401);
    if(authorized.rateLimited)return fail("RATE_LIMITED",429);
    if(op===16) {
      if(!await throttle(redis,"spsec:action-rate:"+sha256(claims.key),20,60))return fail("RATE_LIMITED",429);
      const value=await actionChallenge(redis,claims,JSON.parse(bytes),cfg);
      return value?jsonReply(value,201):fail("INVALID_REQUEST",400);
    }
    try {
      if(!await verifyAction(redis,request,op,options.hpkeWireBytes||bytes,claims,cfg,options)){
        await recordAdmission(redis,"ACTION","REJECTED","PLAY_ACTION");
        return fail("INTEGRITY_REJECTED",403);
      }
    }catch{
      await recordAdmission(redis,"ACTION","UNAVAILABLE","PLAY_UNAVAILABLE");
      return fail("INTEGRITY_UNAVAILABLE",503);
    }
    // Only evaluate reports AFTER independent authentication, replay/budget
    // checks and action Integrity. Parse/strip after proof verification so the
    // authenticated bytes are never replaced by a reserialized body.
    const payload=JSON.parse(bytes);
    let dispatchBytes=bytes;
    if(raspActions.has(op)) {
      const decision=decideRasp(payload?._rasp,claims.versionCode,cfg.rasp);
      await recordRasp(redis,decision,claims.versionCode,cfg.rasp);
      if(decision.deny) {
        await redis.getDel("spc2:session:"+claims.jti);
        return fail("INTEGRITY_REJECTED",403);
      }
      if(record(payload)&&Object.hasOwn(payload,"_rasp")) {
        delete payload._rasp;
        dispatchBytes=Buffer.from(JSON.stringify(payload));
      }
    }
    const headers=new Headers(request.headers);headers.delete("content-length");
    const internal=new Request(new URL("/api/v1/"+routes[op],url),{
      method:"POST",headers,body:dispatchBytes,signal:request.signal});
    bindVerifiedRequest(internal,{...claims,hpke:Boolean(options.hpkeWireBytes)});
    if(diag)diag.stage="dispatch";
    return await (options.dispatch||dispatch)(op,internal);
  } catch(error) {
    // Preserve specific server-owned codes (INVALID_WORKER_RESULT,
    // ENGINE_TIMEOUT, ...) instead of collapsing into SERVICE_UNAVAILABLE.
    const mapped=specificError(error);
    return fail(mapped.code,mapped.status);
  }
}

async function jsonTransportRequest(request,options={}) {
  const catalogDiag={};
  const response=await jsonTransportCore(request,{...options,catalogDiag});
  // Catalog-download failures (session admission, legacy bundle, manifest,
  // chunk) land in the admin incident panel with operation/stage/status/code
  // and bounded version/SDK only. Recording is deduplicated and can never
  // change the response the client receives.
  if(!response.ok&&[1,2,10,13,19,20].includes(catalogDiag.op)){
    try{
      const redis=await (options.storeProvider||store)();
      let code;try{code=(await response.clone().json())?.error?.code;}catch{}
      await recordCatalogDownloadFailure(redis,{op:catalogDiag.op,stage:catalogDiag.stage,
        status:response.status,code,detail:catalogDiag.detail,
        versionCode:catalogDiag.versionCode,sdk:catalogDiag.sdk,appVersion:catalogDiag.appVersion});
    }catch{ /* Diagnostics do not change the terminal decision. */ }
  }
  if(request.headers.get("x-sp-operation")==="2"){
    try {
      const redis=await (options.storeProvider||store)();
      const reason=response.ok?"SESSION_ISSUED":(await response.clone().json()).error?.code||"SESSION_FAILED";
      await recordAdmission(redis,"SESSION",response.ok?"ACCEPTED":"REJECTED",reason);
    }catch{ /* Metrics do not change the terminal decision. */ }
  }
  return response;
}


/** V2 encrypted branch uses the EXACT existing admission, Play, hardware,
 * PoP, action-integrity and worker contracts after decrypting. All PoP/action
 * hashes bind the outer ciphertext rather than a reserialized JSON payload.
 * Older private beta clients remain on their JSON path until HPKE_ONLY.
 */
async function readHpkeBytes(request,limit) {
  if(request.headers.has("content-encoding")||!request.body)throw Error("HPKE_INVALID");
  const length=request.headers.get("content-length");
  if(length && (!/^\d+$/.test(length)||Number(length)>limit))throw Error("INPUT_TOO_LARGE");
  const reader=request.body.getReader(),parts=[];let size=0;
  try {
    for(;;) {
      const {done,value}=await reader.read();if(done)break;
      size+=value.byteLength;
      if(size>limit){await reader.cancel();throw Error("INPUT_TOO_LARGE");}
      parts.push(Buffer.from(value));
    }
  }finally{reader.releaseLock();}
  return Buffer.concat(parts,size);
}
async function boundedReply(reply) {
  const max=96*1024*1024;
  if(Number(reply.headers.get("content-length"))>max)throw Error("HPKE_REPLY_TOO_LARGE");
  const reader=reply.body?.getReader();if(!reader)return Buffer.alloc(0);
  const chunks=[];let size=0;
  try {
    for(;;) {
      const {done,value}=await reader.read();if(done)break;
      size+=value.byteLength;
      if(size>max){await reader.cancel();throw Error("HPKE_REPLY_TOO_LARGE");}
      chunks.push(Buffer.from(value));
    }
  }finally{reader.releaseLock();}
  return Buffer.concat(chunks,size);
}
export async function transportRequest(request,options={}) {
  const type=request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  const env=options.env||process.env;
  const earlyOp=Number(request.headers.get("x-sp-operation")||"");
  const recordEarly=async(stage,status,code)=>{
    if(![1,2,10,13,19,20].includes(earlyOp))return;
    try{await recordCatalogDownloadFailure(await (options.storeProvider||store)(),
      {op:earlyOp,stage,status,code});}catch{}
  };
  if(type!=="application/octet-stream") {
    if(requiresHpke(env)){await recordEarly("transport",426,"ENCRYPTED_TRANSPORT_REQUIRED");
      return fail("ENCRYPTED_TRANSPORT_REQUIRED",426);}
    return jsonTransportRequest(request,options);
  }
  if(!isHpkeEnabled(env)){await recordEarly("transport",503,"SERVICE_UNAVAILABLE");
    return fail("SERVICE_UNAVAILABLE",503);}
  const url=new URL(request.url),name=request.headers.get("x-sp-operation")||"";
  if(request.method!=="POST"||url.search||!/^(1|2|[4-9]|1[0-9]|2[0-9]|3[01])$/.test(name))
    return fail("INVALID_REQUEST",400);
  const op=Number(name);
  if(op>=4 && !(request.headers.get("authorization")||"").startsWith("Bearer ")){
    await recordEarly("transport",401,"UNAUTHORIZED");
    return fail("UNAUTHORIZED",401);
  }
  let opened,stage="edge";
  try {
    // Apply independent edge throttling before accepting large crypto payloads.
    const redis=await (options.storeProvider||store)();
    // Untrusted ciphertext remains length-bounded before HPKE parsing; a
    // high independent edge ceiling prevents normal metadata from exhausting
    // the decoder's shared carrier-IP counter.
    const traffic=rateClass(op);
    const ceiling=traffic==="metadata"?6000:traffic==="admission"?900:
      traffic==="upload"?1200:traffic==="analysis"?720:600;
    if(traffic!=="ads"&&!await throttle(redis,"spc2:hpke-edge:v3:"+traffic+":"+ipKey(request),ceiling,60)){
      await recordCatalogDownloadFailure(redis,{op,stage:"hpke-edge",status:429,code:"RATE_LIMITED"});
      return fail("RATE_LIMITED",429);
    }
    const max=op===5?HPKE_MAX_BYTES:(op===6?1024*1024+512:bodyLimit(op)+512);
    stage="read";
    const wire=await readHpkeBytes(request,max);
    stage="open";
    opened=await openHpkeRequest(wire,op,env);
    stage="replay";
    if(await redis.set("spc2:hpke-replay:"+opened.replayId,"1",{EX:150,NX:true})!=="OK"){
      await recordCatalogDownloadFailure(redis,{op,stage:"hpke-replay",status:400,code:"INVALID_REQUEST"});
      return fail("INVALID_REQUEST",400);
    }
    stage="unpack";
    const decoded=unpackHpkeBody(opened.plaintext,op);
    const headers=new Headers(request.headers);
    headers.set("content-type","application/json");
    headers.delete("content-length");headers.delete("content-encoding");
    const internal=new Request(request.url,{method:"POST",headers,body:decoded,signal:request.signal});
    stage="dispatch";
    const response=await jsonTransportRequest(internal,{...options,hpkeWireBytes:wire});
    await recordSafeHpkeRejection(op,response);
    // TEMPORARY diagnostic (preflight failure, 2026-11-16): op + status only.
    if((op>=25&&op<=30)||op===10||op===19||op===20)console.error('[spdecode-diag] transport op='+op+' status='+response.status);
    stage="reply";
    const responseBytes=await boundedReply(response);
    stage="seal";
    const ciphertext=sealHpkeReply(opened,response.status,responseBytes);
    return new Response(ciphertext,{status:response.status,headers:{
      "Content-Type":"application/octet-stream","Content-Length":String(ciphertext.length),"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"
    }});
  }catch(error) {
    recordSafeHpkeFailure(op,stage,error);
    try{await recordCatalogDownloadFailure(await (options.storeProvider||store)(),
      {op,stage:"hpke-"+stage,status:error?.message==="INPUT_TOO_LARGE"?413:400,
       code:error?.message==="INPUT_TOO_LARGE"?"INPUT_TOO_LARGE":"INVALID_REQUEST",
       detail:classifyHpkeFailure(error)});}catch{}
    // Do not disclose key IDs, invalid tags, keyring state or parsing exceptions.
    // Public HTTP response semantics stay unchanged for untrusted clients.
    return fail(error?.message==="INPUT_TOO_LARGE"?"INPUT_TOO_LARGE":"INVALID_REQUEST",
      error?.message==="INPUT_TOO_LARGE"?413:400);
  }finally {
    if(opened?.plaintext)opened.plaintext.fill(0);
    if(opened?.responseMaterial)opened.responseMaterial.fill(0);
  }
}
