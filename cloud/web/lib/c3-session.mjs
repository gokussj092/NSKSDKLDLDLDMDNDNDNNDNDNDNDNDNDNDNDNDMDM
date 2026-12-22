import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { limits } from "./c3-config.mjs";
import { boundRequestClaims } from "./v2-bound-request.mjs";
import { bindVerifiedRequest } from "./v2-bound-request.mjs";
import { authorizeBoundV1 } from "./bound-auth.mjs";
import { v2Settings } from "./v2-config.mjs";
import {v2DevicePolicyStatus} from "./v2-device-admission-policy.mjs";
import {v2PlayPolicyStatus} from "./v2-play-policy.mjs";
import {v1ProtectionRequired,v1PolicyStatus} from "./v1-protection-policy.mjs";
import { workBudget } from "./device-security.mjs";
import { routes, metadata, uploads, analysisJobs, unmetered } from "./v2-routes.mjs";
import { checkIntegrityVerdict, verifyPlayToken } from "./c3-integrity.mjs";
import { consumeChallenge, ipKey, rememberSession, reserveChallenge, sessionExists, throttle } from "./c3-store.mjs";
const json = object => Buffer.from(JSON.stringify(object)).toString("base64url");
const mac = (data, key) => createHmac("sha256", key).update(data).digest();
export function sign(claims, key) {
  const payload = json(claims);
  return payload + "." + mac(payload, key).toString("base64url");
}
export function verifySignature(token, key, now = Math.floor(Date.now()/1000), audience = "spdecode-android-v1") {
  if (typeof token !== "string" || token.length > 2048 || !/^[\w-]+\.[\w-]+$/.test(token)) return null;
  const [body, tag] = token.split(".");
  const a = Buffer.from(tag, "base64url");
  const b = mac(body, key);
  if (a.length !== b.length || !timingSafeEqual(a,b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString("utf-8"));
    if (p.iss !== "spdecode-cloud" || p.aud !== audience || p.scope !== "decode" ||
        typeof p.jti !== "string" || !/^[0-9a-f-]{36}$/.test(p.jti) ||
        !Number.isInteger(p.iat) || !Number.isInteger(p.exp) ||
        p.exp <= now || p.iat > now + 5 || p.exp - p.iat > (audience==="spdecode-android-v2"?3600:limits.sessionTtlSeconds)) return null;
    return p;
  } catch { return null; }
}
export async function createChallenge(redis, request) {
  const ip = ipKey(request);
  const permitted = await throttle(redis, "spc3:challenge-limit:"+ip, 30, 900);
  if (!permitted) return { error:"RATE_LIMITED", status:429 };
  if (!await throttle(redis,"spsec:challenge:global",600,60)) return {error:"RATE_LIMITED",status:429};
  const challengeId = randomUUID();
  const nonce = randomBytes(32).toString("base64url");
  if (!await reserveChallenge(redis, challengeId, nonce, ip)) return { error:"SERVICE_UNAVAILABLE", status:503 };
  return { challengeId, nonce, expiresIn:limits.challengeTtlSeconds };
}
export async function issueSession(redis, request, body, cfg, verifier = verifyPlayToken, policy = {integrityRequired:true}) {
  const ip = ipKey(request);
  const limited = await throttle(redis,"spc3:admission-limit:"+ip,40,900);
  if (!limited) return { error:"RATE_LIMITED", status:429 };
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      typeof body.challengeId !== "string" || !/^[0-9a-f-]{36}$/.test(body.challengeId) ||
      (body.integrityToken!==undefined && (typeof body.integrityToken !== "string" || body.integrityToken.length>16384))) return { error:"INVALID_REQUEST",status:400 };
  // GETDEL is atomic and consumes challenge even if token is forged/replayed.
  const challenge = await consumeChallenge(redis, body.challengeId, ip);
  if (!challenge) return { error:"EXPIRED_CHALLENGE",status:401 };
  if(policy.integrityRequired){
    if(typeof body.integrityToken!=="string"||body.integrityToken.length<80 ||
       !await verifier(body.integrityToken,challenge.nonce,cfg))
      return {error:"INTEGRITY_REJECTED",status:403};
  }else if(body.integrityToken!==undefined && body.integrityToken!==""){
    return {error:"INVALID_REQUEST",status:400};
  }
  const now = Math.floor(Date.now()/1000);
  const claims = {iss:"spdecode-cloud",aud:"spdecode-android-v1",scope:"decode",iat:now,exp:now+limits.sessionTtlSeconds,jti:randomUUID()};
  if (!await rememberSession(redis,claims.jti,claims.exp)) return {error:"SERVICE_UNAVAILABLE",status:503};
  return {accessToken:sign(claims,cfg.signingKey),tokenType:"Bearer",expiresIn:limits.sessionTtlSeconds};
}
/** One temporary QA credential issued by the VPS operator. The APK never
 * contains the credential: it is entered in Settings and sent only by TLS. */
export async function issueQaSession(redis,request,body,cfg) {
  if(!cfg.configured || !cfg.qaActive)return {error:"QA_DISABLED",status:403};
  const ip=ipKey(request);
  if(!await throttle(redis,"spc3:qa-limit:"+ip,6,900))
    return {error:"RATE_LIMITED",status:429};
  if(!body || typeof body!=="object" || Array.isArray(body) ||
      Object.keys(body).length!==2 ||
      typeof body.challengeId!=="string" ||
      !/^[0-9a-f-]{36}$/.test(body.challengeId) ||
      typeof body.qaCode!=="string" ||
      !/^spqa-[A-Za-z0-9_-]{40,64}$/.test(body.qaCode))
    return {error:"INVALID_REQUEST",status:400};
  const challenge=await consumeChallenge(redis,body.challengeId,ip);
  if(!challenge)return {error:"EXPIRED_CHALLENGE",status:401};
  const expected=await redis.get("spc3:qa:code");
  const actual=createHmac("sha256",cfg.signingKey).update(body.qaCode).digest("hex");
  if(typeof expected!=="string" || !/^[0-9a-f]{64}$/.test(expected) ||
    !timingSafeEqual(Buffer.from(actual,"hex"),Buffer.from(expected,"hex")))
    return {error:"QA_ACCESS_DENIED",status:403};
  const now=Math.floor(Date.now()/1000);
  const ttl=Math.min(limits.sessionTtlSeconds,cfg.qaExpiration-now);
  if(ttl<=0)return {error:"QA_DISABLED",status:403};
  const claims={iss:"spdecode-cloud",aud:"spdecode-android-v1",scope:"decode",
    channel:"qa",iat:now,exp:now+ttl,jti:randomUUID()};
  if(!await rememberSession(redis,claims.jti,claims.exp))
    return {error:"SERVICE_UNAVAILABLE",status:503};
  return {accessToken:sign(claims,cfg.signingKey),tokenType:"Bearer",expiresIn:ttl};
}

export async function requireSession(redis, request, cfg) {
  // V2 context is in-process only; HTTP headers cannot create it.
  const bound = boundRequestClaims(request);
  if (bound) return bound;
  if(!(await v1PolicyStatus()).apiEnabled)return null;
  const bearer = request.headers.get("authorization") || "";
  if (!bearer.startsWith("Bearer ")) return null;
  const boundClaims=verifySignature(bearer.slice(7),cfg.signingKey,undefined,"spdecode-android-v2");
  if (boundClaims) {
    const playPolicy=await v2PlayPolicyStatus();
    const result=await authorizeBoundV1(redis,request,bearer.slice(7),boundClaims,
      {...v2Settings(process.env,{playIntegrityRequired:playPolicy.integrityRequired,playPolicy}),
       deviceRevision:(await v2DevicePolicyStatus()).revision});
    if(result&&!result.rateLimited)bindVerifiedRequest(request,result);
    return result;
  }
  if (await v1ProtectionRequired()) return null;
  const claims = verifySignature(bearer.slice(7), cfg.signingKey);
  if (!claims || (claims.channel && claims.channel!=="qa") ||
      (claims.channel==="qa" && !cfg.qaActive) ||
      !await sessionExists(redis,claims.jti)) return null;
  const path=new URL(request.url).pathname.replace(/^\/api\/v1\//,"");
  const op=Number(Object.keys(routes).find(k=>routes[k]===path));
  // Older signed V1 clients must not spend decoder capacity on status,
  // catalogs, feedback, telemetry or results polling either.
  // Op 31 ads reports are unmetered on every entry path: no throttle,
  // no work budget, never 429 for rate reasons.
  if(unmetered.has(op))return claims;
  if(metadata.has(op))
    return await throttle(redis,"spc3:metadata:v2:"+claims.jti,1200,60)?
      claims:{rateLimited:true};
  if(uploads.has(op))
    return await throttle(redis,"spc3:upload:v2:"+claims.jti,192,60)?
      claims:{rateLimited:true};
  if(analysisJobs.has(op))
    return await throttle(redis,"spc3:analysis:v2:"+claims.jti,40,60)?
      claims:{rateLimited:true};
  // Catalog routes (9/12): cached serving spends no decoder quota and has
  // no simultaneous-job limit; cache-miss work is charged in the gateway.
  if(op===9||op===12)
    return await throttle(redis,"spc3:catalog:v2:"+claims.jti,1200,60)?
      claims:{rateLimited:true};
  const ip = ipKey(request);
  const sessionRate = await throttle(redis,"spc3:decode:v2:"+claims.jti,limits.requestsPerSessionMinute,60);
  const networkRate = await throttle(redis,"spc3:decode-network:v2:"+ip,limits.requestsPerIpWindow,60);
  return sessionRate && networkRate && await workBudget(redis,claims) ? claims : {rateLimited:true};
}
