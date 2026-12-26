/**
 * C3.5 remote provider broker. Public requests provide a reference or an
 * explicit action, NEVER an arbitrary fetch destination or request headers.
 * DNS is checked and pinned to one approved public IPv4 for each TLS request.
 */
import https from "node:https";
import dns from "node:dns/promises";
import net from "node:net";
import {
  createCipheriv, createDecipheriv, createHash, createHmac,
  randomUUID, timingSafeEqual,
} from "node:crypto";
import { inflateSync, deflateSync } from "node:zlib";
import {parseTechplugCode,techplugChallengeRequest,techplugProof,techplugRequest,techplugPackBundle} from "./techplug-protocol.mjs";

export const EHI_ENDPOINT = "https://www.ehi.tools/httpinjector/import_config";
export const NUR_ALLOWED_HOST = "strongteam.co";
export const EHI_ALLOWED_HOST = "www.ehi.tools";
export const MNR_ALLOWED_HOST = "firebasestorage.googleapis.com";
export const HEXCUSTOM_ALLOWED_HOST = "firestore.googleapis.com";
export const TUNNELTWEAK_ALLOWED_HOST = "tunneltweak.com";
export const VEX_ALLOWED_HOST = "www.juanscript.codes";
export const ONESSH_ALLOWED_HOST = "cloud.onessh.net";
export const SSHTUNNEL_ALLOWED_HOST = "vpn.playsmarty.uk";
export const TECHPLUG_ALLOWED_HOST = "techplug-vpn-production.up.railway.app";
const VEX_CLOUD_PATH = "/api/transport/load";
const VEX_ACCESS_PASSWORD = "rdxiNA3WXwfRAjdm@092898yue"; // fixed app secret (vex_tunnel.py)
const TUNNELTWEAK_CLOUD_PATH = "/api/cloudconfig/";
const TUNNELTWEAK_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const HEXCUSTOM_PROJECT = "hexcustom-d3bc9";
export const HC_HOST = "cloudvpn.mrfrankofc.com";
export const HC_SHORT_HOST = "link.playsmarty.uk";
export const MNR_BUCKET = "hamovpn.firebasestorage.app";
export const OMEGA_BUCKET = "omega-eb25a.firebasestorage.app";
export const GOOD_TUNNEL_BUCKET = "good-tunnel.firebasestorage.app";
export const LAGOS_BUCKET = "logos-8236b.firebasestorage.app";
export const CLICK_TUNNEL_BUCKET = "click-tunnel.firebasestorage.app";
// seres:// is shared by Omega Tunnel and Good Tunnel VPN (CAT 167):
// same scheme/object shape, different Firebase buckets. Registered
// once; the broker tries Omega first, then Good on a 404.
const EHI_BUILD = "244";
const MAX_REMOTE_BYTES = 8 * 1024 * 1024;
const MAX_NUR_BYTES = 16 * 1024 * 1024; // matches NUR_TUNNEL_SERVERS.py MAX_INPUT
const NUR_TIMEOUT_MS = 30000; // matches the proven standalone client
const NUR_REDIRECT_LIMIT = 3; // only the same approved HTTPS origin
const MAX_UNCOMPRESSED_BYTES = 8 * 1024 * 1024;
const CONNECT_TIMEOUT_MS = 10000;
const EMOJI_START = 0x1f489;
const EMOJI_END = 0x1f680;
const EMOJI_OFFSET = 128467;
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
const KEY = /^[A-Za-z0-9_]{1,128}$/;
const ERRORS = Object.freeze({
  INVALID_REFERENCE: 400,
  USER_CONSENT_REQUIRED: 400,
  REMOTE_NOT_CONFIGURED: 503,
  REMOTE_NETWORK_DENIED: 502,
  REMOTE_PROVIDER_UNAVAILABLE: 502,
  REMOTE_FORBIDDEN: 403, // vendor denied this key/collection (Hex Custom Firestore rules)
  REMOTE_CONFIG_UNAVAILABLE: 410, // remote link consumed, expired or removed
  REMOTE_RESPONSE_INVALID: 502,
  REMOTE_INTEGRITY_FAILED: 422,
  REMOTE_TOO_LARGE: 413,
  REMOTE_DECODER_FAILED: 422,
  UNSUPPORTED_VARIANT: 422, // device-bound cloud link (one phone only)
});

export class ExternalImportError extends Error {
  constructor(code, reason="") {
    super(code);
    this.name = "ExternalImportError";
    this.code = Object.hasOwn(ERRORS, code) ? code : "REMOTE_PROVIDER_UNAVAILABLE";
    this.status = ERRORS[this.code];
    // Sanitized diagnostics for root-only 'spdecode qa probe-nur'; not included
    // in the public API response. NEVER retain URLs, headers or response bodies.
    this.reason = /^HTTP_[1-5][0-9]{2}$/.test(reason) ||
      ["DNS","TLS","TIMEOUT","CONNECTION","CONNECTION_RESET","CONNECTION_REFUSED","NETWORK_UNREACHABLE","REDIRECT_BLOCKED","REDIRECT_LIMIT"].includes(reason)
      ? reason : "";

  }
}
const fail = code => { throw new ExternalImportError(code); };
export const isExternalImportError = e => e instanceof ExternalImportError;

function strictBase64(encoded, max = MAX_REMOTE_BYTES) {
  if (typeof encoded !== "string" || !encoded || encoded.length > Math.ceil(max / 3) * 4 + 8 ||
      encoded.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded))
    fail("REMOTE_RESPONSE_INVALID");
  const data = Buffer.from(encoded, "base64");
  if (!data.length || data.length > max || data.toString("base64") !== encoded)
    fail("REMOTE_RESPONSE_INVALID");
  return data;
}

export function parseEhiReference(value) {
  if (typeof value !== "string" || value.length > 1024) fail("INVALID_REFERENCE");
  const input = value.trim().replace(/^\ufeff/, "");
  if (KEY.test(input)) return input;
  const match = /^(?:https|ehi):\/\/ehi\.link\/([A-Za-z0-9_]{1,128})$/.exec(input);
  if (match) return match[1];
  const symbols = [...input];
  if (symbols[0]?.codePointAt(0) !== EMOJI_START ||
      symbols.at(-1)?.codePointAt(0) !== EMOJI_END || symbols.length < 3)
    fail("INVALID_REFERENCE");
  let translated = "";
  for (const symbol of symbols.slice(1, -1)) {
    const ascii = symbol.codePointAt(0) - EMOJI_OFFSET;
    if (ascii < 0 || ascii > 127 || !ALPHABET.includes(String.fromCharCode(ascii)))
      fail("INVALID_REFERENCE");
    translated += String.fromCharCode(ascii);
  }
  let decoded;
  try { decoded = strictBase64(translated, 128).toString("utf8"); }
  catch { fail("INVALID_REFERENCE"); }
  if (!KEY.test(decoded)) fail("INVALID_REFERENCE");
  return decoded;
}

export function parseMnrReference(value) {
  if(typeof value!=="string" || value.length>64)fail("INVALID_REFERENCE");
  const match=/^(?:mnrtunneludp:\/\/)?([A-Za-z0-9]{10})$/.exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  return match[1];
}
export function isMnrReference(value) {
  try{parseMnrReference(value);return true;}catch{return false;}
}
export function mnrReferenceUrl(value) {
  // Firebase StorageReference.child() collapses the doubled slash in ://.
  return "https://"+MNR_ALLOWED_HOST+"/v0/b/"+MNR_BUCKET+"/o/"+
    encodeURIComponent("mnrtunneludp:/"+parseMnrReference(value)+".sky");
}
export async function importMnrReference(value,options={}) {
  const id=parseMnrReference(value),url=mnrReferenceUrl(value);
  const fetcher=options.download || downloadApproved;
  let metadata;
  try{
    const raw=await fetcher({url,kind:"mnr",maxBytes:256*1024},options);
    if(!Buffer.isBuffer(raw)||!raw.length||raw.length>256*1024)fail("REMOTE_RESPONSE_INVALID");
    metadata=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));
  }catch(error){if(isExternalImportError(error))throw error;fail("REMOTE_RESPONSE_INVALID");}
  if(!metadata || Array.isArray(metadata) || metadata.bucket!==MNR_BUCKET ||
     metadata.name!=="mnrtunneludp:/"+id+".sky" || typeof metadata.downloadTokens!=="string")
    fail("REMOTE_RESPONSE_INVALID");
  const token=metadata.downloadTokens.split(",")[0];
  if(!/^[A-Za-z0-9_-]{1,256}$/.test(token))fail("REMOTE_RESPONSE_INVALID");
  const data=await fetcher({url:url+"?alt=media&token="+token,kind:"mnr",maxBytes:MAX_REMOTE_BYTES},options);
  if(!Buffer.isBuffer(data)||!data.length||data.length>MAX_REMOTE_BYTES)fail("REMOTE_RESPONSE_INVALID");
  return data;
}

/** Omega/Good Tunnel cloud (CAT 167): seres://<20 chars [0-9a-z]> is
 * the Firebase Storage object seres://<id>.arewrssdfsd in the app
 * bucket (export uploads the same AES-256-GCM container as the .opdr
 * file; import uses getDownloadUrl). Both apps share the scheme with
 * different buckets (Omega first, Good Tunnel on 404); the downloaded
 * bytes go to the shared .opdr worker, whose GCM tag picks the app.
 * Public read rules verified 2026-12-22 on both buckets (missing
 * object -> 404, not 403); resolution mirrors MNR: metadata first,
 * then alt=media with the object's download token. The token never
 * leaves the broker. */
export function parseOmegaReference(value) {
  if(typeof value!=="string" || value.length>64)fail("INVALID_REFERENCE");
  const match=/^seres:\/\/([0-9a-z]{20})$/i.exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  return match[1].toLowerCase();
}
export function isOmegaReference(value) {
  try{parseOmegaReference(value);return true;}catch{return false;}
}
export function omegaReferenceUrl(value,bucket=OMEGA_BUCKET) {
  // Firebase StorageReference.child() collapses the doubled slash in ://.
  if(![OMEGA_BUCKET,GOOD_TUNNEL_BUCKET].includes(bucket))fail("INVALID_REFERENCE");
  return "https://"+MNR_ALLOWED_HOST+"/v0/b/"+bucket+"/o/"+
    encodeURIComponent("seres:/"+parseOmegaReference(value)+".arewrssdfsd");
}
export async function importOmegaReference(value,options={}) {
  const id=parseOmegaReference(value);
  const fetcher=options.download || downloadApproved;
  const buckets=[OMEGA_BUCKET,GOOD_TUNNEL_BUCKET];
  for(let index=0;index<buckets.length;index++){
    const bucket=buckets[index],url=omegaReferenceUrl(value,bucket);
    let metadata;
    try{
      const raw=await fetcher({url,kind:"omega",maxBytes:256*1024},options);
      if(!Buffer.isBuffer(raw)||!raw.length||raw.length>256*1024)fail("REMOTE_RESPONSE_INVALID");
      metadata=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));
    }catch(error){
      // Missing in this bucket: the same seres:// id may belong to the
      // other app. Only a plain not-found falls through.
      if(isExternalImportError(error) && error.code==="REMOTE_CONFIG_UNAVAILABLE" &&
         index<buckets.length-1)continue;
      if(isExternalImportError(error))throw error;fail("REMOTE_RESPONSE_INVALID");}
    if(!metadata || Array.isArray(metadata) || metadata.bucket!==bucket ||
       metadata.name!=="seres:/"+id+".arewrssdfsd" || typeof metadata.downloadTokens!=="string")
      fail("REMOTE_RESPONSE_INVALID");
    const token=metadata.downloadTokens.split(",")[0];
    if(!/^[A-Za-z0-9_-]{1,256}$/.test(token))fail("REMOTE_RESPONSE_INVALID");
    const data=await fetcher({url:url+"?alt=media&token="+token,kind:"omega",maxBytes:MAX_REMOTE_BYTES},options);
    if(!Buffer.isBuffer(data)||!data.length||data.length>MAX_REMOTE_BYTES)fail("REMOTE_RESPONSE_INVALID");
    return data;
  }
  fail("REMOTE_CONFIG_UNAVAILABLE");
}

/** LAGOS VPN / Click Tunnel cloud (CAT 167 same tanda):
 * sup://<20 chars [0-9a-z]> is the Firebase Storage object
 * sup:/<id>.asrewfsf in the LAGOS bucket and xfsd://<20> is
 * xfsd:/<id>.wsuiou in the Click Tunnel bucket (export uploads the
 * same AES-256-GCM container as the .sup/.wsuiou file; import uses
 * getDownloadUrl, whose child() collapses the doubled slash).
 * Public read rules verified 2026-12-22 on both buckets (missing
 * object -> 404, not 403); resolution mirrors Omega/MNR: metadata
 * first, then alt=media with the object's download token. The
 * token never leaves the broker. Downloaded bytes go to the .sup
 * worker (Lagos, shared suffix tries Click on GCM failure) or the
 * .wsuiou worker (Click). Real cloud keys still missing. */
function parseFirebaseKeyReference(value,scheme) {
  if(typeof value!=="string" || value.length>64)fail("INVALID_REFERENCE");
  const match=new RegExp("^"+scheme+":\\/\\/([0-9a-z]{20})$","i").exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  return match[1].toLowerCase();
}
export function parseLagosReference(value) {
  return parseFirebaseKeyReference(value,"sup");
}
export function isLagosReference(value) {
  try{parseLagosReference(value);return true;}catch{return false;}
}
export function lagosReferenceUrl(value) {
  return "https://"+MNR_ALLOWED_HOST+"/v0/b/"+LAGOS_BUCKET+"/o/"+
    encodeURIComponent("sup:/"+parseLagosReference(value)+".asrewfsf");
}
export function parseClickReference(value) {
  return parseFirebaseKeyReference(value,"xfsd");
}
export function isClickReference(value) {
  try{parseClickReference(value);return true;}catch{return false;}
}
export function clickReferenceUrl(value) {
  return "https://"+MNR_ALLOWED_HOST+"/v0/b/"+CLICK_TUNNEL_BUCKET+"/o/"+
    encodeURIComponent("xfsd:/"+parseClickReference(value)+".wsuiou");
}
async function importFirebaseKeyReference({id,bucket,objectName,url,kind},options) {
  const fetcher=options.download || downloadApproved;
  let metadata;
  try{
    const raw=await fetcher({url,kind,maxBytes:256*1024},options);
    if(!Buffer.isBuffer(raw)||!raw.length||raw.length>256*1024)fail("REMOTE_RESPONSE_INVALID");
    metadata=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));
  }catch(error){
    if(isExternalImportError(error))throw error;fail("REMOTE_RESPONSE_INVALID");}
  if(!metadata || Array.isArray(metadata) || metadata.bucket!==bucket ||
     metadata.name!==objectName || typeof metadata.downloadTokens!=="string")
    fail("REMOTE_RESPONSE_INVALID");
  const token=metadata.downloadTokens.split(",")[0];
  if(!/^[A-Za-z0-9_-]{1,256}$/.test(token))fail("REMOTE_RESPONSE_INVALID");
  const data=await fetcher({url:url+"?alt=media&token="+token,kind,maxBytes:MAX_REMOTE_BYTES},options);
  if(!Buffer.isBuffer(data)||!data.length||data.length>MAX_REMOTE_BYTES)fail("REMOTE_RESPONSE_INVALID");
  return data;
}
export async function importLagosReference(value,options={}) {
  const id=parseLagosReference(value);
  return importFirebaseKeyReference({id,bucket:LAGOS_BUCKET,
    objectName:"sup:/"+id+".asrewfsf",url:lagosReferenceUrl(value),kind:"lagos"},options);
}
export async function importClickReference(value,options={}) {
  const id=parseClickReference(value);
  return importFirebaseKeyReference({id,bucket:CLICK_TUNNEL_BUCKET,
    objectName:"xfsd:/"+id+".wsuiou",url:clickReferenceUrl(value),kind:"click"},options);
}

/** TECHPLUG VPN cloud (CAT 167 same tanda): techplug://TPP-<code>
 * or the bare TPP-<code>. The broker runs the app account flow
 * (challenge -> activate -> profiles -> connect per profile, lease
 * released) with a device key derived deterministically from the
 * code, so the account registers exactly one device. The bundle
 * handed to the .tpp worker carries account/profiles/configs only. */
export function parseTechplugReference(value) {
  const code=parseTechplugCode(value);
  if(!code)fail("INVALID_REFERENCE");
  return code;
}
export function isTechplugReference(value) {
  try{parseTechplugReference(value);return true;}catch{return false;}
}
export async function importTechplugReference(value,options={}) {
  const code=parseTechplugReference(value);
  const fetcher=options.download || downloadApproved;
  const call=async request=>{
    const raw=await fetcher({url:request.url,kind:"techplug",
      method:request.method,body:request.body??undefined,headers:request.headers,
      maxBytes:MAX_REMOTE_BYTES},options);
    if(!Buffer.isBuffer(raw)||!raw.length||raw.length>MAX_REMOTE_BYTES)
      fail("REMOTE_RESPONSE_INVALID");
    let doc;try{doc=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));}
    catch{fail("REMOTE_RESPONSE_INVALID");}
    if(!doc||typeof doc!=="object"||Array.isArray(doc))
      fail("REMOTE_RESPONSE_INVALID");
    return doc;
  };
  const proof=async purpose=>techplugProof(code,purpose,
    await call(techplugChallengeRequest(code,purpose)));
  const activated=await call(techplugRequest("/v1/activate",
    {...await proof("activate"),code}));
  if(typeof activated.token!=="string"||!activated.token||
     !activated.account||typeof activated.account!=="object")
    fail("REMOTE_RESPONSE_INVALID");
  const listed=await call(techplugRequest("/v1/profiles",null,activated.token));
  if(!Array.isArray(listed.profiles)||!listed.profiles.length||
     listed.profiles.length>64)fail("REMOTE_RESPONSE_INVALID");
  const connects=[];
  for(const profile of listed.profiles){
    if(!profile||typeof profile.id!=="string"||!profile.id)
      fail("REMOTE_RESPONSE_INVALID");
    const result=await call(techplugRequest("/v1/connect",
      {...await proof("connect"),profile_id:profile.id},activated.token));
    if(result.engine!=="xray"||!result.config||
       typeof result.config!=="object"||Array.isArray(result.config))
      fail("REMOTE_RESPONSE_INVALID");
    connects.push({profile:result.profile||profile,config:result.config});
    if(typeof result.lease==="string"&&result.lease){
      try{await call(techplugRequest("/v1/xray/disconnect",
        {lease:result.lease},activated.token));}catch{}
    }
  }
  try{return techplugPackBundle(activated.account,listed.profiles,connects);}
  catch(error){fail(error.message);}
}

/** Public .hc hosting references, not HTTP Injector's signed cloud protocol. */
export function parseHttpCustomReference(value) {
  if(typeof value!=="string" || value.length>256)fail("INVALID_REFERENCE");
  const input=value.trim();
  const match=/^https:\/\/(cloudvpn\.mrfrankofc\.com|link\.playsmarty\.uk)\/([A-Za-z0-9_-]{1,64})$/.exec(input);
  if(!match || (match[1]===HC_HOST && !/^[A-Za-z0-9_-]{6}$/.test(match[2])))
    fail("INVALID_REFERENCE");
  return input;
}
export function isHttpCustomReference(value) {
  try{parseHttpCustomReference(value);return true;}catch{return false;}
}

/** Server-only adapter for Android versions whose Cloud text catalog supports
 * custom schemes but cannot recognize new HTTPS domains or native endpoints.
 * The adapter never accepts a host, URL or user-controlled network destination.
 */
export function parseHttpCustomLegacyReference(value) {
  if(typeof value!=="string" || value.length>128)fail("INVALID_REFERENCE");
  const match=/^hccloud:\/\/(playsmarty|mrfrank)\/([A-Za-z0-9_-]{1,64})$/i.exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  const host=match[1].toLowerCase()==="playsmarty" ? HC_SHORT_HOST : HC_HOST;
  const alias=match[2];
  if(host===HC_HOST && !/^[A-Za-z0-9_-]{6}$/.test(alias))
    fail("INVALID_REFERENCE");
  return parseHttpCustomReference("https://"+host+"/"+alias);
}
export function isHttpCustomLegacyReference(value) {
  try{parseHttpCustomLegacyReference(value);return true;}catch{return false;}
}
export async function importHttpCustomReference(reference,options={}) {
  const url=parseHttpCustomReference(reference);
  const bytes=await (options.download||downloadApproved)({url,kind:"hc",maxBytes:MAX_REMOTE_BYTES},options);
  if(!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>MAX_REMOTE_BYTES)
    fail("REMOTE_RESPONSE_INVALID");
  // HTML is a landing/error page, never a downloadable HC payload. Do not
  // rewrite the bytes: Latin1/UTF-8 carriers are handled by the existing codec.
  if(/^\s*(?:<!doctype\s+html|<html[\s>])/i.test(bytes.subarray(0,512).toString("utf8")))
    fail("REMOTE_RESPONSE_INVALID");
  return bytes;
}

/** Hex Custom cloud: a bare Firestore document key, never a URL. The key is
 * the document ID in collection "archivos" of project hexcustom-d3bc9; the
 * document's "contenido" field holds the .hexcm bytes (base64). The Firebase
 * web API key is server configuration only (HEXCUSTOM_FIREBASE_API_KEY); it
 * is never accepted from the client and never leaves the server.
 */
export function parseHexCustomReference(value) {
  if(typeof value!=="string" || value.length>64)fail("INVALID_REFERENCE");
  const match=/^(HexCustom-[A-Za-z0-9]{10})$/.exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  return match[1];
}
export function isHexCustomReference(value) {
  try{parseHexCustomReference(value);return true;}catch{return false;}
}
export function hexCustomReferenceUrl(value, apiKey=process.env.HEXCUSTOM_FIREBASE_API_KEY) {
  const key=parseHexCustomReference(value);
  if(typeof apiKey!=="string" || !/^AIza[0-9A-Za-z_-]{35}$/.test(apiKey))
    fail("REMOTE_NOT_CONFIGURED");
  return "https://"+HEXCUSTOM_ALLOWED_HOST+"/v1/projects/"+HEXCUSTOM_PROJECT+
    "/databases/(default)/documents/archivos/"+key+"?key="+apiKey;
}
export function hexCustomConfigured(env=process.env) {
  return env.CLOUD_HEXCUSTOM_IMPORT_ENABLED!=="false" &&
    typeof env.HEXCUSTOM_FIREBASE_API_KEY==="string" &&
    /^AIza[0-9A-Za-z_-]{35}$/.test(env.HEXCUSTOM_FIREBASE_API_KEY);
}
export async function importHexCustomReference(reference,options={}) {
  const key=parseHexCustomReference(reference);
  const env=options.env||process.env;
  if(!hexCustomConfigured(env))fail("REMOTE_NOT_CONFIGURED");
  const url=hexCustomReferenceUrl(key,env.HEXCUSTOM_FIREBASE_API_KEY);
  const raw=await (options.download||downloadApproved)(
    {url,kind:"hexcustom",maxBytes:MAX_REMOTE_BYTES},options);
  if(!Buffer.isBuffer(raw)||!raw.length||raw.length>MAX_REMOTE_BYTES)
    fail("REMOTE_RESPONSE_INVALID");
  let doc;
  try{doc=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));}
  catch{fail("REMOTE_RESPONSE_INVALID");}
  const encoded=doc?.fields?.contenido?.bytesValue;
  if(typeof encoded!=="string"||!encoded)fail("REMOTE_RESPONSE_INVALID");
  // strictBase64 enforces canonical base64 and the size cap; the worker
  // dispatches the bytes by content (HXS3 v3 -> Hex Custom 10.6.7).
  return strictBase64(encoded,MAX_REMOTE_BYTES);
}

/* Only hardcoded vendor destinations are accepted. No user URLs, custom ports,
 * userinfo, IP literals or aliases. MNR media has one generated token query.
 */
/** A UUID shape alone cannot identify its original application. This
 * parser is called only when dispatching to the explicitly allowlisted
 * Tunneltweak broker; the client never supplies hosts or HTTP headers. */
export function parseTunneltweakReference(value) {
  if(typeof value!=="string" || value.length>64)fail("INVALID_REFERENCE");
  const input=value.trim();
  const id=input.replace(/^tunneltweak:\/\//i,"");
  if(!TUNNELTWEAK_UUID.test(id))fail("INVALID_REFERENCE");
  return id.toLowerCase();
}
export function isTunneltweakReference(value) {
  try { parseTunneltweakReference(value); return true; }catch{return false;}
}
export function tunneltweakReferenceUrl(value) {
  return "https://"+TUNNELTWEAK_ALLOWED_HOST+TUNNELTWEAK_CLOUD_PATH+
    parseTunneltweakReference(value);
}
export async function importTunneltweakReference(reference,options={}) {
  const url=tunneltweakReferenceUrl(reference);
  const bytes=await (options.download||downloadApproved)({
    url,kind:"tunneltweak",method:"GET",maxBytes:MAX_REMOTE_BYTES,
    headers:{"User-Agent":"TunnelTweak/1.0 (Android)"},
  },options);
  if(!Buffer.isBuffer(bytes) || !bytes.length || bytes.length>MAX_REMOTE_BYTES ||
     bytes.subarray(0,256).toString("utf8").trimStart().startsWith("<"))
    fail("REMOTE_RESPONSE_INVALID");
  // Validate the fixed-source response shape before handing opaque encrypted
  // profile data to Python. Never parse/decrypt vendor credentials in Node.
  let obj;
  try{obj=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));}
  catch{fail("REMOTE_RESPONSE_INVALID");}
  if(!obj || typeof obj!=="object" || Array.isArray(obj) ||
     typeof obj.config!=="string" || !obj.config || obj.config.length>MAX_REMOTE_BYTES)
    fail("REMOTE_RESPONSE_INVALID");
  return bytes;
}
/** Vex Tunnel cloud: 8-char code, no Play Integrity on this endpoint.
 * A bare code is ambiguous with HTTP Injector Cloud keys, so the
 * public discriminator is vextunnel://cloud/<CODE8>; the bare code is
 * accepted only when the unified endpoint carries provider "vex"
 * (parseVexReference is then called explicitly, never for detection). */
export function parseVexReference(value) {
  if(typeof value!=="string" || value.length>64)fail("INVALID_REFERENCE");
  const match=/^(?:vextunnel:\/\/cloud\/)?([A-Za-z0-9]{8})$/i.exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  return match[1];
}
export function isVexReference(value) {
  return typeof value==="string" && /^vextunnel:\/\/cloud\/[A-Za-z0-9]{8}$/i.test(value.trim());
}
export function vexReferenceUrl(value) {
  return "https://"+VEX_ALLOWED_HOST+VEX_CLOUD_PATH+"?code="+
    parseVexReference(value)+"&access_password="+
    encodeURIComponent(VEX_ACCESS_PASSWORD);
}
export async function importVexReference(reference,options={}) {
  const url=vexReferenceUrl(reference);
  const bytes=await (options.download||downloadApproved)({
    url,kind:"vex",method:"GET",maxBytes:MAX_REMOTE_BYTES,
    headers:{"Accept":"application/json","User-Agent":"VexTunnel/0.0.24",
      "X-App-Package":"codes.juanscript.vextunnel",
      "X-App-Version-Code":"24","X-App-Version-Name":"0.0.24",
      "X-App-Variant":"denjie",
      "X-Report-Device-Id":randomUUID().replaceAll("-",""),
      "X-Report-Installation-Id":randomUUID()},
  },options);
  if(!Buffer.isBuffer(bytes) || !bytes.length || bytes.length>MAX_REMOTE_BYTES)
    fail("REMOTE_RESPONSE_INVALID");
  // Validate the fixed-source response shape before handing the clear
  // profile to the worker: {ok:true,data:{...}} or the honest
  // {ok:false,message:"No saved config"} for an unknown code.
  let obj;
  try{obj=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));}
  catch{fail("REMOTE_RESPONSE_INVALID");}
  if(!obj || typeof obj!=="object" || Array.isArray(obj) || typeof obj.ok!=="boolean")
    fail("REMOTE_RESPONSE_INVALID");
  if(!obj.ok)fail("REMOTE_CONFIG_UNAVAILABLE");
  if(!obj.data || typeof obj.data!=="object" || Array.isArray(obj.data) ||
     !Object.keys(obj.data).length)
    fail("REMOTE_RESPONSE_INVALID");
  return bytes;
}

/** OneSSH cloud: explicit references only. A bare 6-32 char code is
 * ambiguous with HTTP Injector Cloud keys and is NEVER detected here;
 * the accepted discriminators are the vendor URL
 * https://cloud.onessh.net/c/<code>, the app form
 * onessh-cloud://cloud.onessh.net/<code> and the shortened explicit
 * forms onessh://cloud/<code> / onessh-cloud://<code>. The fetch needs
 * the export HWID (?d=) and may burn a one-import link, so callers must
 * collect the HWID first and cache the returned lock for password
 * retries instead of fetching twice. */
export function parseOneSshReference(value) {
  if(typeof value!=="string" || value.length>128)fail("INVALID_REFERENCE");
  const match=/^(?:https:\/\/cloud\.onessh\.net\/c\/|onessh-cloud:\/\/cloud\.onessh\.net\/|onessh:\/\/cloud\/|onessh-cloud:\/\/)([A-Za-z0-9]{6,32})\/?$/i.exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  return match[1];
}
export function isOneSshReference(value) {
  try{parseOneSshReference(value);return true;}catch{return false;}
}
export function oneSshReferenceUrl(value,hwid) {
  if(typeof hwid!=="string" || !/^[A-Za-z0-9-]{4,128}$/.test(hwid))
    fail("INVALID_REFERENCE");
  return "https://"+ONESSH_ALLOWED_HOST+"/cfg/"+parseOneSshReference(value)+
    "?d="+encodeURIComponent(hwid);
}
export async function importOneSshReference(reference,hwid,options={}) {
  const url=oneSshReferenceUrl(reference,hwid);
  const bytes=await (options.download||downloadApproved)({
    url,kind:"onessh",method:"GET",maxBytes:MAX_REMOTE_BYTES,
    headers:{"Accept":"application/json","User-Agent":"OneSSH/3.0 (Android)"},
  },options);
  if(!Buffer.isBuffer(bytes) || !bytes.length || bytes.length>MAX_REMOTE_BYTES)
    fail("REMOTE_RESPONSE_INVALID");
  let obj;
  try{obj=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));}
  catch{fail("REMOTE_RESPONSE_INVALID");}
  if(!obj || typeof obj!=="object" || Array.isArray(obj) || typeof obj.ok!=="boolean")
    fail("REMOTE_RESPONSE_INVALID");
  if(!obj.ok)fail("REMOTE_CONFIG_UNAVAILABLE");
  if(typeof obj.lock!=="string" || !/^onessh-lock:\/\/[A-Za-z0-9_-]+$/.test(obj.lock))
    fail("REMOTE_RESPONSE_INVALID");
  // Hand the worker only the locked link text (.onessh carrier); the
  // signed OSX1 envelope is verified/decoded there, never in Node.
  return Buffer.from(obj.lock,"utf8");
}

/** SSH Tunnel (PlaySmarty) cloud: one-time share link
 * https://vpn.playsmarty.uk/c/<token43>#<key43>, plus the explicit
 * sshtunnel-cloud://<token43>#<key43> form published in the text
 * catalog. The fragment is the SSHT envelope passphrase (never sent to
 * the vendor: only the token is claimed). Claim reserves the payload
 * for ~120 s; the caller MUST complete after a successful decode or
 * cancel on failure, exactly like the app, so a failed decode does
 * not burn the user's one-time config. Device-bound links (hardware
 * attestation / SSHD wrap for one phone) are cancelled and reported
 * UNSUPPORTED_VARIANT, never guessed at. Verified live 2026-12-26
 * with a self-published synthetic config: publish -> claim
 * {payload, claim_id, lease_seconds} -> SSHT v2 opens with the
 * fragment key -> complete {status:"consumed"} -> re-claim 404. */
export function parseSshTunnelReference(value) {
  if(typeof value!=="string" || value.length>256)fail("INVALID_REFERENCE");
  const match=/^(?:https:\/\/vpn\.playsmarty\.uk\/c\/|sshtunnel-cloud:\/\/)([A-Za-z0-9_-]{43})#([A-Za-z0-9_-]{43})$/.exec(value.trim());
  if(!match)fail("INVALID_REFERENCE");
  return {token:match[1],key:match[2]};
}
export function isSshTunnelReference(value) {
  try{parseSshTunnelReference(value);return true;}catch{return false;}
}
function sshTunnelRequest(action,body) {
  return {url:"https://"+SSHTUNNEL_ALLOWED_HOST+"/api/config/"+action,
    kind:"sshtunnel",method:"POST",maxBytes:256*1024,
    headers:{"Content-Type":"application/json","Accept":"application/json"},
    body:Buffer.from(JSON.stringify(body),"utf8")};
}
async function sshTunnelCall(action,body,options) {
  const raw=await (options.download||downloadApproved)(
    sshTunnelRequest(action,body),options);
  if(!Buffer.isBuffer(raw)||!raw.length||raw.length>256*1024)
    fail("REMOTE_RESPONSE_INVALID");
  let obj;
  try{obj=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));}
  catch{fail("REMOTE_RESPONSE_INVALID");}
  if(!obj||typeof obj!=="object"||Array.isArray(obj))
    fail("REMOTE_RESPONSE_INVALID");
  return obj;
}
export async function claimSshTunnelReference(reference,options={}) {
  const {token,key}=parseSshTunnelReference(reference);
  const obj=await sshTunnelCall("claim",{token},options);
  const claimId=obj.claim_id;
  if(typeof claimId!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(claimId))
    fail("REMOTE_RESPONSE_INVALID");
  const settle=async action=>{
    try{await sshTunnelCall(action,{token,claim_id:claimId},options);}
    catch{/* reservation expires on its own; never mask the result */}
  };
  // Device-bound variant: hardware attestation challenge and/or an
  // SSHD wrap sealed to one phone. Release the reservation so the
  // owner can still import it on that phone.
  if(obj.hardware_auth_version!==undefined||
     obj.device_auth_required===true||obj.attestation_required===true){
    await settle("cancel");
    fail("UNSUPPORTED_VARIANT");
  }
  let bytes;
  try{bytes=strictBase64(obj.payload,131072+291);}
  catch{await settle("cancel");fail("REMOTE_RESPONSE_INVALID");}
  if(bytes.subarray(0,4).equals(Buffer.from("SSHD"))){
    bytes.fill(0);await settle("cancel");fail("UNSUPPORTED_VARIANT");
  }
  if(!bytes.subarray(0,4).equals(Buffer.from("SSHT"))){
    bytes.fill(0);await settle("cancel");fail("REMOTE_RESPONSE_INVALID");
  }
  return {bytes,key,
    complete:()=>settle("complete"),cancel:()=>settle("cancel")};
}

export function approvedUrl(address, kind, env=process.env) {
  if(kind==="sshtunnel") {
    // Exact fixed-host POST endpoints only; token/claim ride in the
    // JSON body, never in the URL.
    if(!["claim","complete","cancel"].some(action=>
        address==="https://"+SSHTUNNEL_ALLOWED_HOST+"/api/config/"+action))
      fail("REMOTE_NETWORK_DENIED");
    return new URL(address);
  }
  if(kind==="onessh") {
    // Exact fixed-host URL only: /cfg/<code> with exactly ?d=<hwid>.
    const match=/^https:\/\/cloud\.onessh\.net\/cfg\/([A-Za-z0-9]{6,32})\?d=([A-Za-z0-9-]{4,128})$/.exec(address);
    if(!match)fail("REMOTE_NETWORK_DENIED");
    const result="https://"+ONESSH_ALLOWED_HOST+"/cfg/"+match[1]+"?d="+match[2];
    if(result!==address)fail("REMOTE_NETWORK_DENIED");
    return new URL(result);
  }
  if(kind==="vex") {
    // Exact fixed-host URL only: /api/transport/load with exactly
    // ?code=<8 alnum>&access_password=<fixed app secret>.
    let result;
    try{
      const match=/^https:\/\/www\.juanscript\.codes\/api\/transport\/load\?code=([A-Za-z0-9]{8})&access_password=rdxiNA3WXwfRAjdm%40092898yue$/.exec(address);
      if(!match)fail("REMOTE_NETWORK_DENIED");
      result=vexReferenceUrl(match[1]);
    }catch{fail("REMOTE_NETWORK_DENIED");}
    if(result!==address)fail("REMOTE_NETWORK_DENIED");
    return new URL(result);
  }
  if(kind==="tunneltweak") {
    let parsed;
    try{parsed=new URL(address);}catch{fail("REMOTE_NETWORK_DENIED");}
    if(parsed.protocol!=="https:" || parsed.hostname!==TUNNELTWEAK_ALLOWED_HOST ||
       parsed.port || parsed.username || parsed.password || parsed.search ||
       parsed.hash || parsed.href!==address ||
       !parsed.pathname.startsWith(TUNNELTWEAK_CLOUD_PATH) ||
       parsed.href!==tunneltweakReferenceUrl(
         parsed.pathname.slice(TUNNELTWEAK_CLOUD_PATH.length)))
      fail("REMOTE_NETWORK_DENIED");
    return parsed;
  }
  if(kind==="hc") {
    let result;
    try{result=parseHttpCustomReference(address);}catch{fail("REMOTE_NETWORK_DENIED");}
    if(result!==address)fail("REMOTE_NETWORK_DENIED");
    return new URL(result);
  }
  if(kind==="hexcustom") {
    // Exact Firestore document URL only: fixed project/collection/key and
    // exactly ?key=<the configured Firebase API key>, nothing else.
    let result;
    try{
      const match=/^https:\/\/firestore\.googleapis\.com\/v1\/projects\/hexcustom-d3bc9\/databases\/\(default\)\/documents\/archivos\/(HexCustom-[A-Za-z0-9]{10})\?key=(AIza[0-9A-Za-z_-]{35})$/.exec(address);
      if(!match)fail("REMOTE_NETWORK_DENIED");
      result=hexCustomReferenceUrl(match[1],env.HEXCUSTOM_FIREBASE_API_KEY);
    }catch{fail("REMOTE_NETWORK_DENIED");}
    if(result!==address)fail("REMOTE_NETWORK_DENIED");
    return new URL(result);
  }
  if(kind==="techplug") {
    let parsed;try{parsed=new URL(address);}catch{fail("REMOTE_NETWORK_DENIED");}
    if(parsed.protocol!=="https:"||parsed.hostname!==TECHPLUG_ALLOWED_HOST||
       parsed.port||parsed.username||parsed.password||parsed.search||parsed.hash||
       !["/v1/challenge","/v1/activate","/v1/profiles","/v1/connect","/v1/xray/disconnect"].includes(parsed.pathname)||
       parsed.href!==address)fail("REMOTE_NETWORK_DENIED");
    return parsed;
  }
  const expectedHost = kind === "ehi" ? EHI_ALLOWED_HOST : kind === "nur" ? NUR_ALLOWED_HOST : kind === "mnr" || kind === "omega" || kind === "lagos" || kind === "click" ? MNR_ALLOWED_HOST : "";
  if (typeof address !== "string" || address.length > 2048 || !expectedHost)
    fail("REMOTE_NETWORK_DENIED");
  let parsed;
  try { parsed = new URL(address); } catch { fail("REMOTE_NETWORK_DENIED"); }
  if (parsed.protocol !== "https:" || parsed.hostname !== expectedHost ||
      parsed.port || parsed.username || parsed.password || (kind!=="mnr" && kind!=="omega" && kind!=="lagos" && kind!=="click" && parsed.search) || parsed.hash ||
      parsed.pathname.length > 256 || parsed.href !== address ||
      (kind === "ehi" && parsed.href !== EHI_ENDPOINT))
    fail("REMOTE_NETWORK_DENIED");
  if(kind==="omega" && (!/^\/v0\/b\/(omega-eb25a|good-tunnel)\.firebasestorage\.app\/o\/seres%3A%2F[0-9a-z]{20}\.arewrssdfsd$/.test(parsed.pathname) ||
      (parsed.search!=="" && !/^\?alt=media&token=[A-Za-z0-9_-]{1,256}$/.test(parsed.search))))
    fail("REMOTE_NETWORK_DENIED");
  if(kind==="lagos" && (!/^\/v0\/b\/logos-8236b\.firebasestorage\.app\/o\/sup%3A%2F[0-9a-z]{20}\.asrewfsf$/.test(parsed.pathname) ||
      (parsed.search!=="" && !/^\?alt=media&token=[A-Za-z0-9_-]{1,256}$/.test(parsed.search))))
    fail("REMOTE_NETWORK_DENIED");
  if(kind==="click" && (!/^\/v0\/b\/click-tunnel\.firebasestorage\.app\/o\/xfsd%3A%2F[0-9a-z]{20}\.wsuiou$/.test(parsed.pathname) ||
      (parsed.search!=="" && !/^\?alt=media&token=[A-Za-z0-9_-]{1,256}$/.test(parsed.search))))
    fail("REMOTE_NETWORK_DENIED");
  if(kind==="mnr" && (!/^\/v0\/b\/hamovpn\.firebasestorage\.app\/o\/mnrtunneludp%3A%2F[A-Za-z0-9]{10}\.sky$/.test(parsed.pathname) ||
      (parsed.search!=="" && !/^\?alt=media&token=[A-Za-z0-9_-]{1,256}$/.test(parsed.search))))fail("REMOTE_NETWORK_DENIED");
  return parsed;
}

/** Refuse non-public, private, documentation, benchmark and reserved IPv4.
 * IPv6-only hosts fail closed in C3.5; no DNS rebinding between check/TLS.
 */
export function publicIpv4(address) {
  if (net.isIP(address) !== 4) return false;
  const parts = address.split(".").map(Number);
  const [a,b,c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 168 || b === 0 && c === 0 || b === 0 && c === 2 ||
      b === 88 && c === 99)) return false;
  if (a === 198 && (b === 18 || b === 19 || b === 51 && c === 100)) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a === 192 && b === 0 && c === 0) return false;
  return true;
}

export async function pinnedAddresses(host, resolver = dns.lookup) {
  // The only legal hosts come from approvedUrl; never accept raw user host.
  if (![EHI_ALLOWED_HOST, NUR_ALLOWED_HOST, MNR_ALLOWED_HOST, HEXCUSTOM_ALLOWED_HOST,
    TUNNELTWEAK_ALLOWED_HOST, VEX_ALLOWED_HOST, ONESSH_ALLOWED_HOST, SSHTUNNEL_ALLOWED_HOST, TECHPLUG_ALLOWED_HOST, HC_HOST, HC_SHORT_HOST].includes(host)) fail("REMOTE_NETWORK_DENIED");
  let answers;
  try { answers = await resolver(host, {all:true, family:4, verbatim:true}); }
  catch { fail("REMOTE_NETWORK_DENIED"); }
  if (!Array.isArray(answers) || !answers.length || answers.length > 32 ||
      answers.some(r => r.family !== 4 || !publicIpv4(r.address)))
    fail("REMOTE_NETWORK_DENIED");
  return answers.map(r => r.address);
}

/** Private broker: validated DNS and TLS are pinned per HTTPS hop. NUR
 * follows only bounded SAME-host redirects; HC follows its two-host allowlist.
 * Unlike Python urllib's broader
 * automatic redirect handling; EHI rejects all redirects as before.
 */
export async function downloadApproved({url,kind,method="GET",body,headers={},maxBytes=MAX_REMOTE_BYTES},
    {resolve = dns.lookup, request = https.request, env = process.env} = {}) {
  const initial=approvedUrl(url,kind,env);
  const upperLimit=kind==="nur" ? MAX_NUR_BYTES : MAX_REMOTE_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes<1 || maxBytes>upperLimit ||
      (!["GET","POST"].includes(method) || ["hc","hexcustom","tunneltweak","vex","onessh"].includes(kind) && (method!=="GET" || body!==undefined)))
    fail("REMOTE_NETWORK_DENIED");

  const timeout=kind==="nur" ? NUR_TIMEOUT_MS : CONNECT_TIMEOUT_MS;
  const deadline=Date.now()+timeout+5000;
  const visited=new Set();

  const reasonFromError=error=>{
    if(error?.name==="AbortError" || ["ETIMEDOUT","ESOCKETTIMEDOUT"].includes(error?.code))
      return "TIMEOUT";
    if(["ENOTFOUND","EAI_AGAIN"].includes(error?.code))return "DNS";
    if(["ECONNRESET","EPIPE"].includes(error?.code))return "CONNECTION_RESET";
    if(error?.code==="ECONNREFUSED")return "CONNECTION_REFUSED";
    if(["ENETUNREACH","EHOSTUNREACH"].includes(error?.code))return "NETWORK_UNREACHABLE";
    if(typeof error?.code==="string" &&
       (/^ERR_TLS_/.test(error.code) || /CERT|SSL/.test(error.code)))return "TLS";
    return "CONNECTION";
  };
  const failTransport=(code,reason)=>{throw new ExternalImportError(code,reason);};
  let address=initial.href;
  for(let hops=0;hops<=NUR_REDIRECT_LIMIT;hops++){
    if(visited.has(address))failTransport("REMOTE_PROVIDER_UNAVAILABLE","REDIRECT_LIMIT");
    visited.add(address);
    const destination=approvedUrl(address,kind,env);
    // DNS re-checked on every redirect and bound to the same HTTPS socket.
    const resolved=await pinnedAddresses(destination.hostname,resolve);
    // Python urllib tries the next resolved address after a socket failure.
    // Retry NUR only, across independently validated public IPv4s, never on
    // HTTP errors or TLS certificate failures. Keep one global deadline.
    let result;
    const addresses=kind==="nur"?resolved.slice(0,8):resolved.slice(0,1);
    for(let index=0;index<addresses.length;index++){
      const selected=addresses[index];
      const timeLeft=deadline-Date.now();
      if(timeLeft<=0)failTransport("REMOTE_PROVIDER_UNAVAILABLE","TIMEOUT");
      try{
        result=await new Promise((resolvePromise,rejectPromise)=>{
      let settled=false,req;
      const accept=value=>{
        if(settled)return;
        settled=true;clearTimeout(timer);
        resolvePromise(value);
      };
      const reject=(code,reason)=>{
        if(settled)return;
        settled=true;clearTimeout(timer);
        rejectPromise(new ExternalImportError(code,reason));
      };
      const controller=new AbortController();
      const timer=setTimeout(()=>{
        reject("REMOTE_PROVIDER_UNAVAILABLE","TIMEOUT");
        req?.destroy();
        controller.abort();
      },Math.min(timeout+1000,timeLeft));
      const options={
        method, signal:controller.signal,agent:false,rejectUnauthorized:true,
        minVersion:"TLSv1.2",timeout:Math.min(timeout,timeLeft),
        headers:{...headers,"Accept-Encoding":"identity","Connection":"close"},
        lookup:(host,opts,callback)=>{
          if(host!==destination.hostname)return callback(new Error("hostname mismatch"));
          // Node 22's autoSelectFamily calls lookup({all:true}) and REQUIRES
          // an array of {address,family}. A scalar silently fails with
          // ERR_INVALID_IP_ADDRESS before the HTTPS connection is attempted.
          if(opts?.all===true)return callback(null,[{address:selected,family:4}]);
          callback(null,selected,4);
        },
      };
      try{
        req=request(destination,options,res=>{
          const status=res.statusCode;
          if(status!==200){
            res.destroy();
            if(["nur","hc"].includes(kind) && method==="GET" &&
                [301,302,303,307,308].includes(status)){
              let next;
              try{
                const target=res.headers.location;
                if(typeof target!=="string" || target.length>2048)
                  throw new Error("missing redirect");
                next=new URL(target,destination);
                approvedUrl(next.href,kind,env);
                // NUR stays same-host; HC can cross only to its other fixed reference host.
                if(kind==="nur" && next.hostname!==initial.hostname)
                  throw new Error("cross-host redirect denied");
              }catch{
                return reject("REMOTE_NETWORK_DENIED","REDIRECT_BLOCKED");
              }
              return accept({redirect:next.href});
            }
            if(kind==="hexcustom" && status===403)
              return reject("REMOTE_FORBIDDEN");
            if(["ehi","mnr","hc","hexcustom","tunneltweak","vex","onessh","omega","lagos","click"].includes(kind) && [404,410].includes(status))
              return reject("REMOTE_CONFIG_UNAVAILABLE");
            if(kind==="sshtunnel" && [404,409,410].includes(status))
              return reject("REMOTE_CONFIG_UNAVAILABLE");
            if(kind==="sshtunnel" && status===403)
              return reject("UNSUPPORTED_VARIANT");
            return reject("REMOTE_PROVIDER_UNAVAILABLE","HTTP_"+String(status));
          }
          if(kind==="hc" && /^(?:text\/html|application\/xhtml\+xml)(?:;|$)/i.test(String(res.headers["content-type"]||""))){
            res.destroy();return reject("REMOTE_RESPONSE_INVALID");
          }
          const encoding=res.headers["content-encoding"];
          if(encoding && encoding!=="identity"){
            res.destroy();return reject("REMOTE_RESPONSE_INVALID");
          }
          const announced=res.headers["content-length"];
          if(announced!==undefined && (!/^\d+$/.test(String(announced)) ||
              Number(announced)>maxBytes)){
            res.destroy();return reject("REMOTE_TOO_LARGE");
          }
          let size=0;
          const chunks=[];
          res.on("data",chunk=>{
            if(settled)return;
            size+=chunk.length;
            if(size>maxBytes){
              res.destroy();req.destroy();
              return reject("REMOTE_TOO_LARGE");
            }
            chunks.push(chunk);
          });
          res.on("end",()=>{
            if(settled)return;
            if(!size)return reject("REMOTE_RESPONSE_INVALID");
            accept({data:Buffer.concat(chunks,size)});
          });
          res.on("error",error=>reject("REMOTE_PROVIDER_UNAVAILABLE",reasonFromError(error)));
          res.on("aborted",()=>reject("REMOTE_PROVIDER_UNAVAILABLE","CONNECTION"));
        });
        req.on("timeout",()=>{req.destroy();reject("REMOTE_PROVIDER_UNAVAILABLE","TIMEOUT");});
        req.on("error",error=>reject("REMOTE_PROVIDER_UNAVAILABLE",reasonFromError(error)));
        if(body!==undefined)req.write(body);
        req.end();
      }catch(error){
        reject("REMOTE_PROVIDER_UNAVAILABLE",reasonFromError(error));
      }
        });
        break;
      }catch(error){
        const retryable=error instanceof ExternalImportError &&
          error.code==="REMOTE_PROVIDER_UNAVAILABLE" &&
          ["CONNECTION","CONNECTION_RESET","CONNECTION_REFUSED",
           "NETWORK_UNREACHABLE","TIMEOUT"].includes(error.reason);
        if(!retryable || index===addresses.length-1 || Date.now()>=deadline)
          throw error;
      }
    }
    if(result.data)return result.data;
    if(!result.redirect || !["nur","hc"].includes(kind) || hops===NUR_REDIRECT_LIMIT)
      failTransport("REMOTE_PROVIDER_UNAVAILABLE","REDIRECT_LIMIT");
    address=result.redirect;
  }
  failTransport("REMOTE_PROVIDER_UNAVAILABLE","REDIRECT_LIMIT");
}

// Android Java URLEncoder encodes ~ and punctuation and replaces '+' with %2B.
const formEncode = v => encodeURIComponent(String(v)).replace(/[!'()*~]/g,c=>
  "%"+c.charCodeAt(0).toString(16).toUpperCase());
const shaUpper = (name,text) => createHash(name).update(text,"utf8").digest("hex").toUpperCase();
export function buildEhiRequest(key,{signKey,now=Math.floor(Date.now()/1000),nonce=randomUUID(),identity=randomUUID()}={}) {
  if (!KEY.test(key)) fail("INVALID_REFERENCE");
  if (typeof signKey !== "string" || signKey.length !== 32 ||
      !Number.isSafeInteger(now) || now < 1 ||
      !/^[0-9a-f-]{36}$/.test(nonce))
    fail("REMOTE_NOT_CONFIGURED");
  const headers={
    "x-nonce":nonce,"x-timestamp":String(now),"x-sign-version":"1.0",
    "x-uid":shaUpper("sha1",identity),"x-did":shaUpper("md5",identity),
    "x-platform":"android","x-device":"Android","x-os-api":"35",
    "x-app-build":EHI_BUILD,
  };
  const entries=Object.entries({...headers,config_key:key})
    .sort(([a],[b])=>a<b?-1:a>b?1:0);
  const canonical=entries.map(([k,v])=>k+"="+v).join("&");
  const message=["POST",EHI_ENDPOINT,canonical].map(formEncode).join("&");
  headers["x-signature"]=formEncode(createHmac("sha1",Buffer.from(formEncode("-1")+"&"+formEncode(signKey),"utf8"))
    .update(message,"utf8").digest("base64"));
  return {
    url:EHI_ENDPOINT,method:"POST",
    headers:{...headers,"Content-Type":"application/x-www-form-urlencoded",
      "Accept":"application/json","User-Agent":"okhttp/4.12.0"},
    body:Buffer.from("config_key="+key,"ascii"),
  };
}
export function unwrapEhiResponse(source,{responseKey}) {
  if (!Buffer.isBuffer(source) || source.length>MAX_REMOTE_BYTES)
    fail("REMOTE_RESPONSE_INVALID");
  let doc;
  try {doc=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(source));}
  catch {fail("REMOTE_RESPONSE_INVALID");}
  // The vendor responded at the application level: the reference may be
  // expired, already consumed or removed. Not a decoding engine failure.
  if (!doc || doc.code!==200) fail("REMOTE_CONFIG_UNAVAILABLE");
  const envelope=strictBase64(doc.data);
  if (envelope.length<64 || (envelope.length-48)%16 !== 0)
    fail("REMOTE_RESPONSE_INVALID");
  if (typeof responseKey !== "string" || Buffer.byteLength(responseKey,"utf8")!==32)
    fail("REMOTE_NOT_CONFIGURED");
  const shared=Buffer.from(responseKey,"utf8");
  const iv=envelope.subarray(0,16), mac=envelope.subarray(16,48), encrypted=envelope.subarray(48);
  const computed=createHmac("sha256",shared).update(encrypted).digest();
  if (computed.length!==mac.length || !timingSafeEqual(computed,mac))
    fail("REMOTE_INTEGRITY_FAILED");
  let inflated;
  try {
    const cipher=createDecipheriv("aes-256-cbc",shared,iv);
    const compressed=Buffer.concat([cipher.update(encrypted),cipher.final()]);
    inflated=inflateSync(compressed,{maxOutputLength:MAX_UNCOMPRESSED_BYTES});
  } catch {fail("REMOTE_INTEGRITY_FAILED");}
  let clear;
  try {clear=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(inflated));}
  catch {fail("REMOTE_RESPONSE_INVALID");}
  if (!clear || clear.status!=="success") fail("REMOTE_CONFIG_UNAVAILABLE");
  const ciphertext=strictBase64(clear.config_data);
  if (ciphertext.length % 16!==0) fail("REMOTE_DECODER_FAILED");
  // Same Java DataOutputStream binary format as Android's temporary EHI envelope.
  const wrapped=Buffer.alloc(2+3+8+2+3+8+4+8+ciphertext.length);
  let offset=0;
  wrapped.writeUInt16BE(3,offset);offset+=2;wrapped.write("ehi",offset,"ascii");offset+=3;
  offset+=8;wrapped.writeUInt16BE(3,offset);offset+=2;wrapped.write(EHI_BUILD,offset,"ascii");offset+=3;
  offset+=8;wrapped.writeUInt32BE(ciphertext.length,offset);offset+=4;
  offset+=8;ciphertext.copy(wrapped,offset);
  return wrapped; // never return the encrypted envelope or secrets to Android
}

export function nurConfigured(env=process.env) {
  try {
    if (env.CLOUD_NUR_FETCH_ENABLED!=="true") return false;
    approvedUrl(env.CLOUD_NUR_CATALOG_URL,"nur");
    return true;
  } catch {return false;}
}
export function ehiConfigured(env=process.env) {
  return env.CLOUD_EHI_IMPORT_ENABLED==="true" &&
    typeof env.CLOUD_EHI_SIGN_KEY==="string" &&
    env.CLOUD_EHI_SIGN_KEY.length===32 &&
    typeof env.CLOUD_EHI_RESPONSE_KEY==="string" &&
    Buffer.byteLength(env.CLOUD_EHI_RESPONSE_KEY,"utf8")===32;
}
export async function importEhiReference(reference,{env=process.env,transport=downloadApproved}={}) {
  const key=parseEhiReference(reference); // no network before validation
  if (!ehiConfigured(env)) fail("REMOTE_NOT_CONFIGURED");
  const request=buildEhiRequest(key,{signKey:env.CLOUD_EHI_SIGN_KEY});
  const raw=await transport({...request,kind:"ehi",maxBytes:MAX_REMOTE_BYTES});
  return unwrapEhiResponse(raw,{responseKey:env.CLOUD_EHI_RESPONSE_KEY});
}
export async function downloadNur({env=process.env,transport=downloadApproved}={}) {
  if (!nurConfigured(env)) fail("REMOTE_NOT_CONFIGURED");
  const raw=await transport({
    url:env.CLOUD_NUR_CATALOG_URL,kind:"nur",method:"GET",
    // Match NUR_TUNNEL_SERVERS.py: urllib has only these two outbound headers.
    headers:{"User-Agent":"NUR TUNNEL VPN","Accept-Encoding":"identity"},
    maxBytes:MAX_NUR_BYTES,
  });
  if (!Buffer.isBuffer(raw) || !raw.length || raw.length>MAX_NUR_BYTES)
    fail("REMOTE_RESPONSE_INVALID");
  return raw;
}
