/** Singapore Plus VPN 65.8/code4000112 (CAT 169) signed catalog protocol.
 *
 * POST /api/servers.php action=app_list lists every server's metadata
 * (config fields empty); the real config of one granted server comes
 * from POST /api/remote_session.php action=create, whose
 * encrypted_bundle is AES-256-GCM with key SHA-256(device_id +
 * "error502!"). Both POSTs are HMAC-SHA256 signed exactly as the app
 * does (B4.f). The HMAC secret embedded in the APK lives only in
 * protected server env SPDECODE_SINGAPORE_PLUS_HMAC_SECRET (never git,
 * catalog, bundle or logs); SPDECODE_SINGAPORE_PLUS_DEVICE_ID is the
 * server's own stable id (synthetic default). Without the secret the
 * card stays decodeEnabled=false (fail-closed, ATR/TechPlug pattern).
 * Live 2026-12-24: 322 servers, 18 free granted and opened complete,
 * 304 premium access_denied -> honest partial "(Parcial)".
 */
import {createHash,createHmac,createDecipheriv} from "node:crypto";

export const SINGAPORE_PLUS_ORIGIN="https://vpn.usermatrix.my.id";
export const SINGAPORE_PLUS_AGENT=
 "Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C Build/UP1A.231005.007)";
const PACKAGE="com.redoy.myapplication";
const DEFAULT_DEVICE_ID="a1b2c3d4e5f60708";

export function singaporePlusConfigured(env=process.env){
 return typeof env.SPDECODE_SINGAPORE_PLUS_HMAC_SECRET==="string"&&
  /^[!-~]{16,256}$/.test(env.SPDECODE_SINGAPORE_PLUS_HMAC_SECRET);
}
export function singaporePlusDeviceId(env=process.env){
 const value=(env.SPDECODE_SINGAPORE_PLUS_DEVICE_ID||"").trim().toLowerCase();
 return /^[0-9a-f]{8,64}$/.test(value)?value:DEFAULT_DEVICE_ID;
}
function signedRequest(path,params,env,ts){
 if(!singaporePlusConfigured(env))throw Error("REMOTE_NOT_CONFIGURED");
 const body=new URLSearchParams(params).toString();
 const stamp=String(ts??Math.floor(Date.now()/1000));
 const canon=["POST",path,stamp,
  createHash("sha256").update(body,"utf8").digest("hex"),
  "x-app-distribution:playstore",`x-app-package:${PACKAGE}`].join("\n");
 const signature=createHmac("sha256",env.SPDECODE_SINGAPORE_PLUS_HMAC_SECRET)
  .update(canon,"utf8").digest("hex");
 return {name:path,url:SINGAPORE_PLUS_ORIGIN+path,
  agent:SINGAPORE_PLUS_AGENT,method:"POST",
  body:Buffer.from(body,"utf8"),
  headers:{"Content-Type":"application/x-www-form-urlencoded; charset=UTF-8",
   "X-App-Distribution":"playstore","X-App-Package":PACKAGE,
   "X-App-Timestamp":stamp,"X-App-Signature":signature}};
}
export function singaporePlusAppListRequest(env=process.env,ts){
 return signedRequest("/api/servers.php",
  {action:"app_list",device_id:singaporePlusDeviceId(env)},env,ts);
}
export function singaporePlusSessionRequest(serverId,env=process.env,ts){
 if(!/^[0-9]{1,12}$/.test(String(serverId)))
  throw Error("REMOTE_RESPONSE_INVALID");
 return signedRequest("/api/remote_session.php",
  {action:"create",device_id:singaporePlusDeviceId(env),
   server_id:String(serverId)},env,ts);
}
/** Open one AES-256-GCM-DEVICE-ID bundle; returns the plain JSON object. */
export function singaporePlusDecryptBundle(bundle,deviceId){
 if(!bundle||bundle.alg!=="AES-256-GCM-DEVICE-ID"||
    typeof bundle.iv!=="string"||typeof bundle.tag!=="string"||
    typeof bundle.ciphertext!=="string")
  throw Error("REMOTE_RESPONSE_INVALID");
 const key=createHash("sha256").update(deviceId+"error502!","utf8").digest();
 const decipher=createDecipheriv("aes-256-gcm",key,
  Buffer.from(bundle.iv,"base64"));
 decipher.setAuthTag(Buffer.from(bundle.tag,"base64"));
 const plain=Buffer.concat([decipher.update(
  Buffer.from(bundle.ciphertext,"base64")),decipher.final()]);
 const doc=JSON.parse(plain.toString("utf8"));
 if(!doc||typeof doc!=="object"||Array.isArray(doc))
  throw Error("REMOTE_RESPONSE_INVALID");
 return doc;
}
/** Bundle for the offline worker: opened catalog data only, no secret. */
export function singaporePlusPackBundle(servers,summary,opened,sealedIds){
 if(!Array.isArray(servers)||!servers.length||servers.length>2048||
    !Number.isSafeInteger(opened)||opened<0||opened>servers.length||
    !Array.isArray(sealedIds)||sealedIds.length>servers.length)
  throw Error("REMOTE_RESPONSE_INVALID");
 const bundle=Buffer.from(JSON.stringify({
  kind:"spdecode-singapore-plus-v1",servers,
  summary:summary??null,opened,sealedIds}),"utf8");
 if(!bundle.length||bundle.length>8*1024*1024)
  throw Error("REMOTE_TOO_LARGE");
 return bundle;
}
