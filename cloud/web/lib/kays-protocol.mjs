/** Kays VPN 0.1.67/code167 (CAT 161) Supabase RPC protocol.
 *
 * The app talks to three fixed RPC endpoints with a publishable apikey
 * header plus an embedded app key (p_key) and a random local device id.
 * Every secret value lives only in protected server env (never in git,
 * the public catalog, the worker bundle result or logs):
 *   SPDECODE_KAYS_API_KEY        publishable apikey header value
 *   SPDECODE_KAYS_APP_KEY        embedded p_key
 *   SPDECODE_KAYS_PAYLOAD_SECRET sealed-payload HMAC secret (64 hex)
 *   SPDECODE_KAYS_DEVICE_ID      the server's own stable device id
 *                                (35-46 chars, app alphabet); it is NOT
 *                                any user's phone device id.
 * The signing-certificate SHA-256 below is a public fingerprint (the
 * Sibo precedent keeps its cert hash in supplied-integrations.mjs).
 * No Play Integrity/AppCheck exists on this route: approval is
 * automatic for a fresh device and plugs/servers payloads open with
 * the HMAC proof alone. Requestable entries are not assigned to a
 * fresh device (payload2 answers HTTP 403 "Not assigned"), so the
 * broker never asks for them; they ship as metadata + payloadMissing.
 */
import {createHmac,createDecipheriv,randomBytes,timingSafeEqual} from "node:crypto";

export const KAYS_CATALOG_URL="https://zzknbfubycepunxlozmu.supabase.co/rest/v1/rpc/kv_app_catalog";
export const KAYS_BOOT_URL="https://zzknbfubycepunxlozmu.supabase.co/rest/v1/rpc/kv_app_boot";
export const KAYS_PAYLOAD_URL="https://zzknbfubycepunxlozmu.supabase.co/rest/v1/rpc/kv_app_payload2";
export const KAYS_AGENT="Dalvik/2.1.0 (Linux; U; Android 14)";
const KAYS_SIG_HASH="4e4935b5280b11237de88672458447fb36cdf287c38e758467bdd40bdc6293ef";
const DEVICE_RE=/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{35,46}$/;
const ENTRY_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const KAYS_MAX_ENTRIES=200;
export const KAYS_MAX_PLAIN=2*1024*1024;

export function kaysConfigured(env=process.env){
 return typeof env.SPDECODE_KAYS_API_KEY==="string"&&
  /^[!-~]{20,256}$/.test(env.SPDECODE_KAYS_API_KEY)&&
  typeof env.SPDECODE_KAYS_APP_KEY==="string"&&
  /^[!-~]{4,128}$/.test(env.SPDECODE_KAYS_APP_KEY)&&
  typeof env.SPDECODE_KAYS_PAYLOAD_SECRET==="string"&&
  /^[0-9a-f]{64}$/.test(env.SPDECODE_KAYS_PAYLOAD_SECRET)&&
  typeof env.SPDECODE_KAYS_DEVICE_ID==="string"&&
  DEVICE_RE.test(env.SPDECODE_KAYS_DEVICE_ID);
}
function config(env){
 if(!kaysConfigured(env))throw Error("REMOTE_NOT_CONFIGURED");
 return {apiKey:env.SPDECODE_KAYS_API_KEY,appKey:env.SPDECODE_KAYS_APP_KEY,
  secret:env.SPDECODE_KAYS_PAYLOAD_SECRET,device:env.SPDECODE_KAYS_DEVICE_ID};
}
function rpcRequest(url,body,env){
 const c=config(env);
 return {url,agent:KAYS_AGENT,method:"POST",
  headers:{apikey:c.apiKey,"Content-Type":"application/json",Accept:"application/json"},
  body:Buffer.from(JSON.stringify(body))};
}
export function kaysCatalogRequest(env=process.env){
 const c=config(env);
 return {name:"servers",...rpcRequest(KAYS_CATALOG_URL,
  {p_key:c.appKey,p_device:c.device},env)};
}
export function kaysBootRequest(env=process.env){
 const c=config(env);
 return rpcRequest(KAYS_BOOT_URL,{p_key:c.appKey,p_device:c.device},env);
}
export function kaysPayloadRequest(entry,env=process.env,
    {timestamp=Date.now(),nonce=null}={}){
 const c=config(env);
 if(!ENTRY_RE.test(entry))throw Error("REMOTE_RESPONSE_INVALID");
 const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
 const n=nonce??[...randomBytes(48)].filter(b=>b<248)
  .slice(0,24).map(b=>alphabet[b%62]).join("");
 if(!/^[A-Za-z0-9]{24}$/.test(n)||!Number.isSafeInteger(timestamp))
  throw Error("REMOTE_RESPONSE_INVALID");
 const proof=createHmac("sha256",Buffer.from(c.secret,"hex"))
  .update(`payload|${c.device}|${entry}|${timestamp}|${n}|${KAYS_SIG_HASH}`,"utf8")
  .digest("hex");
 return {nonce:n,request:rpcRequest(KAYS_PAYLOAD_URL,
  {p_key:c.appKey,p_device:c.device,p_entry:entry,p_ts:timestamp,
   p_nonce:n,p_sig:KAYS_SIG_HASH,p_proof:proof},env)};
}
/** Open one sealed kv_app_payload2 reply. Returns the plain payload
 * text (a vless/vmess/trojan/ss/ssh link, Xray JSON or kvpn1: text),
 * or {deny,serverTime} for the app's own deny envelope. */
export function kaysDecryptPayload(reply,entry,nonce,env=process.env){
 const c=config(env);
 let doc;try{doc=JSON.parse(Buffer.from(reply).toString("utf8"));}
 catch{throw Error("REMOTE_RESPONSE_INVALID");}
 if(!doc||typeof doc!=="object"||Array.isArray(doc))
  throw Error("REMOTE_RESPONSE_INVALID");
 if(doc.deny!==undefined){
  if(!Number.isSafeInteger(doc.deny))throw Error("REMOTE_RESPONSE_INVALID");
  return {deny:doc.deny,
   serverTime:Number.isSafeInteger(doc.serverTime)?doc.serverTime:null};
 }
 const {n,iv,ct,tag}=doc;
 if(typeof n!=="string"||!/^[0-9a-f]{16,64}$/.test(n)||
    typeof iv!=="string"||!/^[0-9a-f]{32}$/.test(iv)||
    typeof ct!=="string"||!/^[0-9a-f]+$/.test(ct)||ct.length%32!==0||
    ct.length>2*KAYS_MAX_PLAIN||
    typeof tag!=="string"||!/^[0-9a-f]{64}$/.test(tag))
  throw Error("REMOTE_RESPONSE_INVALID");
 const ctx=`${c.device}|${entry}|${nonce}|${n}`;
 const base=Buffer.concat([Buffer.from(c.secret,"hex"),
  Buffer.from(KAYS_SIG_HASH,"hex")]);
 const encKey=createHmac("sha256",base).update(`e|${ctx}`,"utf8").digest();
 const macKey=createHmac("sha256",base).update(`m|${ctx}`,"utf8").digest();
 const ivBytes=Buffer.from(iv,"hex"),ctBytes=Buffer.from(ct,"hex");
 const expected=createHmac("sha256",macKey)
  .update(Buffer.concat([ivBytes,ctBytes,Buffer.from(n,"hex"),
   Buffer.from(ctx,"utf8")])).digest();
 if(!timingSafeEqual(expected,Buffer.from(tag,"hex")))
  throw Error("REMOTE_RESPONSE_INVALID");
 let plain;
 try{
  const decipher=createDecipheriv("aes-256-cbc",encKey,ivBytes);
  plain=Buffer.concat([decipher.update(ctBytes),decipher.final()]);
 }catch{throw Error("REMOTE_RESPONSE_INVALID");}
 if(!plain.length||plain.length>KAYS_MAX_PLAIN)
  throw Error("REMOTE_RESPONSE_INVALID");
 return {payload:plain.toString("utf8")};
}
/** Validate the plain catalog reply and strip everything that must
 * never reach a result: ad IDs and the device profile identity. */
export function kaysParseCatalog(reply){
 let doc;try{doc=JSON.parse(Buffer.from(reply).toString("utf8"));}
 catch{throw Error("REMOTE_RESPONSE_INVALID");}
 if(!doc||typeof doc!=="object"||Array.isArray(doc))
  throw Error("REMOTE_RESPONSE_INVALID");
 const catalog={};
 let total=0;
 for(const kind of ["plugs","servers","requestable"]){
  const list=doc[kind]??[];
  if(!Array.isArray(list))throw Error("REMOTE_RESPONSE_INVALID");
  total+=list.length;
  if(total>KAYS_MAX_ENTRIES)throw Error("REMOTE_TOO_LARGE");
  catalog[kind]=list.map(entry=>{
   if(!entry||typeof entry!=="object"||Array.isArray(entry)||
      typeof entry.id!=="string"||!ENTRY_RE.test(entry.id))
    throw Error("REMOTE_RESPONSE_INVALID");
   return entry;
  });
 }
 if(doc.profile&&typeof doc.profile==="object"&&!Array.isArray(doc.profile)){
  const {deviceId,updateUrl,username,nickname,...profile}=doc.profile;
  catalog.profile=profile;
 }
 return catalog;
}
export function kaysParseBoot(reply){
 let doc;try{doc=JSON.parse(Buffer.from(reply).toString("utf8"));}
 catch{throw Error("REMOTE_RESPONSE_INVALID");}
 const keys=doc?.keys;
 if(!Array.isArray(keys)||keys.length>8)throw Error("REMOTE_RESPONSE_INVALID");
 return keys.map(key=>{
  if(!key||!Number.isSafeInteger(key.epoch)||key.epoch<0||key.epoch>255||
     typeof key.k!=="string"||Buffer.from(key.k,"base64").length!==32)
   throw Error("REMOTE_RESPONSE_INVALID");
  return {epoch:key.epoch,k:key.k};
 });
}
/** Internal web->worker bundle. Boot keys ride inside it (fetched
 * fresh per catalog, the Halcon/Sibo context precedent) so the
 * offline worker can open kvpn1: payloads; they never reach the
 * result JSON. Requestable entries get no payload attempt. */
export function kaysPackBundle(catalog,payloads,missing,bootKeys){
 const bytes=Buffer.from(JSON.stringify({kind:"spdecode-kays-catalog-v1",
  catalog,payloads,missing,bootKeys}));
 if(bytes.length>8*1024*1024)throw Error("REMOTE_TOO_LARGE");
 return bytes;
}
