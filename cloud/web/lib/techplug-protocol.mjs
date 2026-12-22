/** TECHPLUG VPN 1.0.3/code4 (CAT 167 same tanda) account protocol.
 *
 * The app has no file export and no public catalog: access is an
 * activation code (TPP-...) bound to an EC P-256 device key kept in
 * Android Keystore. Activation is challenge -> sign -> /v1/activate,
 * then Bearer token for /v1/profiles and /v1/connect per profile
 * (Xray VLESS/Trojan config + lease; the lease is released with
 * /v1/xray/disconnect). Verified live 2026-12-22 with the operator
 * code: 1 assigned profile, complete config, 0 sealed.
 *
 * The broker derives the device key deterministically from the code
 * (SHA-256 seed -> P-256), so repeated activations present the SAME
 * public key and register exactly one device on the account instead
 * of burning a device slot per fetch (verified: device_count stable
 * across re-activations). The live catalog card uses the operator
 * code from protected server env only:
 *   SPDECODE_TECHPLUG_CODE  activation code (TPP-...)
 * never in git, the public catalog, the bundle or logs. The bundle
 * handed to the worker carries account/profiles/configs only: no
 * code, no token, no lease. An expired/rejected code degrades to
 * REMOTE_PROVIDER_UNAVAILABLE; the card is decodeEnabled only when
 * the env code is configured.
 */
import {createECDH,createHash,createPrivateKey,sign} from "node:crypto";

export const TECHPLUG_ORIGIN="https://techplug-vpn-production.up.railway.app";
export const TECHPLUG_HOST="techplug-vpn-production.up.railway.app";
export const TECHPLUG_AGENT="TECHPLUGVPN/1.0.3";
export const TECHPLUG_CODE_RE=/^TPP-[A-Z0-9]{16,64}$/;
const PATHS=new Set(["/v1/challenge","/v1/activate","/v1/profiles",
 "/v1/connect","/v1/xray/disconnect"]);

export function parseTechplugCode(value){
 if(typeof value!=="string")return null;
 const code=value.trim().replace(/^\ufeff/,"")
  .replace(/^techplug:\/\//i,"").replace(/[\s\u200b\ufeff]+/g,"")
  .toUpperCase();
 return TECHPLUG_CODE_RE.test(code)?code:null;
}
export function techplugConfigured(env=process.env){
 return parseTechplugCode(env.SPDECODE_TECHPLUG_CODE)!==null;
}
export function techplugDeviceKey(code){
 const seed=createHash("sha256")
  .update("spdecode-techplug-device-v1\0"+code,"utf8").digest();
 const ecdh=createECDH("prime256v1");ecdh.setPrivateKey(seed);
 const point=ecdh.getPublicKey();
 const priv=createPrivateKey({format:"jwk",key:{kty:"EC",crv:"P-256",
  x:point.subarray(1,33).toString("base64url"),
  y:point.subarray(33,65).toString("base64url"),
  d:seed.toString("base64url")}});
 const prefix=Buffer.from(
  "3059301306072a8648ce3d020106082a8648ce3d030107034200","hex");
 return {priv,publicKey:Buffer.concat([prefix,point]).toString("base64")};
}
export function techplugRequest(path,data=null,token=null){
 if(!PATHS.has(path))throw Error("REMOTE_NETWORK_DENIED");
 return {name:path,url:TECHPLUG_ORIGIN+path,agent:TECHPLUG_AGENT,
  method:data?"POST":"GET",
  body:data?Buffer.from(JSON.stringify(data),"utf8"):null,
  headers:{Accept:"application/json","X-TPP-Engines":"xray",
   "X-TPP-Features":"legacy-tls-test-v1",
   ...(data?{"Content-Type":"application/json"}:{}),
   ...(token?{Authorization:"Bearer "+token}:{})}};
}
export function techplugProof(code,purpose,challenge){
 const key=techplugDeviceKey(code);
 if(!challenge||typeof challenge.id!=="string"||
    typeof challenge.message!=="string"||challenge.message.length>4096)
  throw Error("REMOTE_RESPONSE_INVALID");
 return {public_key:key.publicKey,challenge_id:challenge.id,
  signature:sign("sha256",Buffer.from(challenge.message,"utf8"),
   {key:key.priv,dsaEncoding:"der"}).toString("base64")};
}
export function techplugChallengeRequest(code,purpose){
 return techplugRequest("/v1/challenge",
  {public_key:techplugDeviceKey(code).publicKey,purpose});
}
/** Bundle for the offline worker: decrypted account data only. */
export function techplugPackBundle(account,profiles,connects){
 if(!account||typeof account!=="object"||Array.isArray(account)||
    !Array.isArray(profiles)||!profiles.length||profiles.length>64||
    !Array.isArray(connects)||connects.length!==profiles.length)
  throw Error("REMOTE_RESPONSE_INVALID");
 const cleanAccount={...account};delete cleanAccount.session;
 const bundle=Buffer.from(JSON.stringify({kind:"spdecode-techplug-v1",
  account:cleanAccount,profiles,
  connects:connects.map(c=>({profile:c.profile,config:c.config}))}),"utf8");
 if(!bundle.length||bundle.length>8*1024*1024)
  throw Error("REMOTE_TOO_LARGE");
 return bundle;
}
