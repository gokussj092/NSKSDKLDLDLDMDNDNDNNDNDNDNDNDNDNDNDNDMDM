/** Backend-only source inventory for the owner's 2026-11-14 application batches. */
import {readFileSync,existsSync} from "node:fs";
import {join} from "node:path";
import {randomBytes,randomUUID,createHmac,createHash} from "node:crypto";
import {DEFAULT_DTUNNEL_REQUEST_ID} from "./dtunnel-credentials.server.mjs";
import {PENDING_CATALOGS} from "./catalog-provider-policy.mjs";
import {kaysConfigured,kaysCatalogRequest} from "./kays-protocol.mjs";
import {freeAcessConfigured,freeAcessCatalogRequest} from "./free-acess-protocol.mjs";
import {techplugConfigured} from "./techplug-protocol.mjs";
import {singaporePlusConfigured,singaporePlusAppListRequest} from "./singapore-plus-protocol.mjs";

const deployed=join(process.cwd(),"content/supplied-integrations.json");
const source=existsSync(deployed)?deployed:new URL("../content/supplied-integrations.json",import.meta.url);
const document=JSON.parse(readFileSync(source,"utf8"));
// CAT 176 (2026-12-26, pending, not deployed): counts apps/cards 236->237, formats 363->364 (.spark new; .sip already registered, shared with SocksIP Tunnel, supplied reader first with frozen C0 retry on plain failure), supplied 167->168, text 167 (no text scheme), CATALOG_VERSION 175->176 once. Net Spark x Smoker (NetSpark-SocksIP) 15.14.11/131 NEW supplied CONNECTED complete, distinct from Net Spark CAT 173 (com.newtoolsworks.sockstunnel; .spark/.sip VER8 = Base64 AES-128-ECB + VER8 + AES-256-GCM Java-serialized SerSocksIP 61 fields, real sample verified complete 0 sealed with exact round-trip, Fpassword exposed decrypted only, legacy VER7 without sample honest UNSUPPORTED_VERSION; live catalog complete 8 free servers via dedicated broker on ONE keep-alive pinned connection, ref8+proxy8+rec4 IP-bound, server/password opened 8/8, 0 sealed, no catalog_url/raw encrypted fields in result; no text scheme, no cloud-by-ID; forensic DOUBTFUL). SSH Tunnel 4.7/41 exact repeat CAT 157, untouched (its .SSHTUN was a single-use cloud link, not redeemed). 
// CAT 175 (2026-12-25, pending, not deployed): counts apps/cards 235->236, formats 363 (no file format), supplied 166->167, text 167 (no text scheme), CATALOG_VERSION 174->175 once. CHIDO TUNNEL VIP 18/18 NEW supplied CONNECTED free/guest complete (com.chido.tunnel; live GET chidito1-gc.com:81/chidotunel/api.php?hwid=spdecode plain JSON, no secret, 41 servidores, payload cipher Base64 ((plain[i]^90)+i)&0xFF opened 41/41, 31 clean ASCII + 10 garbled upstream flagged exactly as the app decodes, 0 sealed; decoded payload/SNI/Host/port + hardcoded VPS MX1 neogamez.myftp.biz / MX2 chipmex.ddns.net + raw extra fields as-is, admin/update/evento/saldo noise dropped; VIP catalog unverified, free/guest labeled honestly; no file/text/cloud-by-ID; forensic DOUBTFUL). Real sample/VIP HWID missing. 
// CAT 174 (2026-12-25, pending, not deployed): counts apps/cards 233->235, formats 362->363 (.h4x new, shared by both), supplied 164->166, text 167 (no text scheme), CATALOG_VERSION 173->174 once. VENOM VPN 1.1/2 NEW supplied CONNECTED complete (com.danaelh444.vpn, H4X Injector template; live catalog 10 regions/32 servers, credentials 32/32 opened, 0 sealed; .h4x v1/legacy complete synthetic, v2 dynamic date key honest partial, server denied fresh keys 403; no text/cloud by ID; forensic DOUBTFUL). VMX VPN PLUS 1.1/2 NEW supplied CONNECTED complete (com.vmxplus.vpn, same H4X template; live 6 regions/43 servers, credentials 43/43 opened, 0 sealed; .h4x v1/legacy complete synthetic, v2 dynamic honest partial 403; no text/cloud by ID; forensic DOUBTFUL). Real .h4x samples missing for both. 
// CAT 173 (2026-12-25, pending, not deployed): counts apps/cards 233 (no new cards), formats 360->362 (.smok/.ml new), supplied 161->164, text 164->167 (muslimtunnel://, falcon://, MRVPN://), CATALOG_VERSION 172->173 once. Net Spark 1.0.28/34 NEW supplied FILE_ONLY (com.muslimtunnel.app, DarkTunnel fork with different native keys; .smok/muslimtunnel:// unlocked complete, locked complete with native constants recovered statically, real locked sample verified complete 0 sealed, no cloud/live catalog; forensic DOUBTFUL). FalconDNS 1.0/1 NEW supplied FILE_ONLY text-only (com.example.falcondns; falcon:// Base64 JSON d/i/s/k complete, real sample verified complete in analysis, no file/cloud/live catalog; forensic DOUBTFUL). MR VPN TUNNEL 1.0.597/597 NEW supplied FILE_ONLY (com.sshproxy.vpn, armv7+arm64 one entry; .ml MVCP v3 no-password complete fixed key, password PBKDF2-600k/210k with credentialFields password, real samples password-protected+expired PASSWORD_REQUIRED verified; MRVPN://V2. ChaCha20-Poly1305 complete offline synthetic, legacy v1 Firestore key not connected honest partial, no cloud/live catalog; forensic DOUBTFUL). 
// CAT 172 (2026-12-25, pending, not deployed): counts apps/cards 232->233, formats 360 (shared .rj/.js update file, no new suffix), supplied 160->161, text 163->164 (hometunnel://), CATALOG_VERSION 171->172 once. Home Tunnel VPN 1.7/3 NEW supplied CONNECTED complete (com.aunglay.hometunnelvpn; signed config.php catalog, block-glyph+Base64+AES-256-CBC envelope, XXTEA fields; live Version 1.74, 138 servers/38 networks, 467 fields opened/0 sealed; .rj/.js offline update same envelope synthetic, hometunnel:// XXTEA export plain complete and HWID-bound with user HWID, real samples missing; no cloud-by-ID, premium login is account only; forensic DOUBTFUL). 
// CAT 171 (2026-12-24, pending, not deployed): counts apps/cards 232, formats 360 (.n4 already registered, credentialFields now password), supplied 159->160, text 162->163 (n4://), CATALOG_VERSION 170->171 once. N4 VPN 1.0.11/13 NEW supplied FILE_ONLY (com.n4vpn.app): live catalog GitHub raw-s-x/core config.json/version.json HTTP 404 today and VIP is an account login service (snot.nandavip.tech/n4vip), so no card/live catalog; .n4 file + n4:// text container alg none plain profile and AES-256-GCM/PBKDF2-HmacSHA256 120000 user-password complete synthetic 0 sealed, password-required honest without it, expiry/HWID surfaced not enforced, real sample missing; forensic DOUBTFUL. 
// CAT 170 same tanda (2026-12-24, pending, not deployed): +SombraHN VPN 1.0.0/1 supplied FILE_ONLY (.shn), supplied 158->159, formats 359->360, apps/cards 232, text 162, CATALOG_VERSION stays 170.
// CAT 169 same tanda (2026-12-24, not deployed): counts apps/cards 232, formats 357->358 (.1ftnb), supplied 158, text 160->161 (vipsnipherpro://), CATALOG_VERSION stays 169. 1FTunnel 0.7.25/151 -> 0.7.26/152 repeat update: keySlot 2 root, envelope 4-5, compact 1ftunnel://c/ + QR 1FTC:/1FTNL: revalidated with slot 2, .1ftnb backup, seal v2 hidden-fields honest partial (fake visible host/SNI/payload flagged, credentials server+device sealed; real sample lockMode 2 password pending, no live catalog/cloud; forensic DOUBTFUL for seal design). VIP Snipher Pro 2.9/29 exact repeat: file/text RENZ zero-fill fix opens the 2 previously sealed SNIHost/Payload envelopes, vipsnipherpro:// text registered (decoder-verified synthetic, real export missing; catalog 0 sealed; forensic DOUBTFUL). VertexSnipher 0.1.46/46 exact repeat, live now HTTP 426 app_update_required (min vc51, current vc52) behind device identity + Play Integrity, card stays disabled; snipher:// cloud payload flattening (uuid/user/pass) synthetic; forensic DOUBTFUL. Amber V2Ray 1.8.9-sample/37 repeat update (file-only, no supplied/card): .amberv2ray format/key unchanged, live catalog subscription-sealed 403, 0 profiles; forensic DOUBTFUL. DocNet VPN exact repeat, untouched. NEVER VPN 60/60 analysis/forensic only (KovSec+Pairip sealed, 0 fields opened, no card/format; forensic DOUBTFUL). 
// CAT 169 (2026-12-24, Pedro order, not deployed): +FastCrypt VPN 1.0.7/7 CONNECTED complete (live Version 1.1.3, 112 servers, 1057 leaves, 508 fields/0 sealed; forensic DOUBTFUL), +Singapore Plus VPN 65.8/4000112 CONNECTED honest partial (signed broker, secret only env SPDECODE_SINGAPORE_PLUS_HMAC_SECRET fail-closed; live 322 servers, 18 free opened complete, 304 premium access_denied sealed; forensic DOUBTFUL), +VPN 1.1.31/62 SUPPLIED_STATIC complete (1 embedded Shadowsocks, 0 sealed, no endpoint; forensic UNSAFE), +Bolt Shield 6.0/6 CONNECTED complete (live Version 1.6.3, 15 servers, 57 fields/0 sealed; forensic DOUBTFUL), +TAMJ Connect 5.0.18 FILE_ONLY formats complete (.noc + tamjconnect:// + opencfg:// plain and locked v3/v4 complete synthetic, native KEK recovered statically from libopencfg_lock.so, legacy password-locked v2 honest partial, real sample missing, no card/live/cloud; forensic DOUBTFUL), +Nitro Vpn 7.0.0/7 CONNECTED complete (live Version 1.3.1, 6 servers, 57 leaves, 24 fields/0 sealed; forensic DOUBTFUL). Repeats: LITRON VPN 3.6.4/32 LTZ3 pure-Python complete (live litron365 Version 345, 8/86, 1977 leaves, 0 sealed; old latestv2ray decommission source replaced), Shield VPN 20.0/20 LTZ3 complete (live shield21 Version 32.5, 8/63, 1494 leaves, 0 sealed), XtraVPN 1.0.51/78 version only (asset 1.0.2 1 server, CUSTOM_CODE_URL_REQUIRED unchanged, real xtravpn:// sample missing). VPN - 2027 removed same tanda by Pedro order (single ephemeral session config, no server list; analysis only, not catalogued). Counts apps/cards 227->232 (TAMJ file/text only, no card), formats 356->357, supplied 152->158, text 158->160, CATALOG_VERSION 168->169 once. 
// CAT 168 same tanda (2026-12-22, Pedro order, not deployed): Guruz
// family repo move conf/edd -> ama (guruz-tunnel live 1.1 -> 7.7,
// guruz-vpn 3.5 -> 4.2, vc-vpn 1.4 -> 4.9, tunelguard-vpn 7.3 ->
// 10.3) + followUrlUpdater on the four requests: the broker reads
// url_updater from the decrypted STGCM document and follows it
// only to an exact guruzgh-ed raw URL for the same file
// (guruz-updater.mjs), so the next vendor repo move needs no new
// delivery. Counts unchanged apps 227, supplied 152.
// CAT 168 same tanda (2026-12-22): +atr-tunnel 1.3/13 CONNECTED
// (RENZ modo 0/1/2, live Version 2.1.79, 31 servers/1035 networks,
// 6343 fields opened/0 sealed; catalog token only via secretQuery
// env SPDECODE_ATR_TUNNEL_CATALOG_TOKEN, never in git; .atrtunnel
// carrier + .js/.rj update file, atrtunnel:// text synthetic
// complete, real sample missing; zam:// cloud not connected:
// embedded GitHub token not used, no real link; forensic UNSAFE).
// Supplied 151->152, CATALOG_VERSION stays 168.
// CAT 168 (2026-12-22): +mobivpn 0.0.157/157 PLAY_INTEGRITY_REQUIRED
// (mobi:// text complete synthetic, live Play Integrity + RSA sealed,
// pending card). Guruz Tunnel supplied version 18.6/186 -> 21.4/214
// repeat. Supplied 150->151.
// CAT 167 same tanda (2026-12-22): +lagos-vpn 4.0/4 CONNECTED
// (GitHub raw logosvpn, XXTEA + CFB/CBC fields, live v2.2.2 3/17,
// 248 fields/0 sealed; .sup AES-256-GCM synthetic exact, real
// sample missing, suffix shared with Click Tunnel; sup:// Firebase
// Storage cloud via c35 broker). Click Tunnel 1.0/1 was already
// supplied CONNECTED (not redone, not double-counted); this tanda
// only connects its xfsd:// Firebase cloud. Supplied 149->150.
// CAT 167 same tanda (2026-12-22): +techplug-vpn 1.0.3/4 CONNECTED
// (activation-code account, deterministic device key, live 1 profile
// complete 0 sealed; operator code only in env, techplug:// cloud
// for the user own code; no file export). Supplied 148->149.
// CAT 167 (2026-12-22): +omega-tunnel 1.0/1 supplied CONNECTED
// (GitHub raw DefUpdateURL, XXTEA body + CFB/CBC fields, live v2.1.1
// 3 servers/16 tweaks, 235 fields opened/0 sealed; .opdr/.arewrssdfsd
// AES-256-GCM profile synthetic exact, real sample missing; seres://
// Firebase Storage cloud via c35 broker, dual-bucket with Good).
// CAT 167 same tanda: +good-tunnel-vpn 1.0/1 CONNECTED (live 5.1.4
// 8/25, 400/400, 0 sealed; shared .opdr/.arewrssdfsd GCM, password
// gate), +kumasi-vpn 205.0.0/205 CONNECTED (live v1.7 12/152, 0
// sealed; .kmv synthetic, cloud key not connected), +mavenx-shield
// 2.0.17/47 CONNECTED (live 1.0.99, 124 servers, 0 sealed; no
// suffix/text/cloud). One Shield exact repeat, no overlay.
// Supplied 144->148.
// CAT 166 same tanda (2026-12-21): free-acess 1.0/1157 FILE_ONLY ->
// CONNECTED live card (secure-main AES-256-GCM envelope, 4 groups/
// 14 profiles, 448 settings fields/282 non-empty/0 sealed verified
// live with the operator online key; panel origin + access key only
// in server env via free-acess-protocol.mjs, never in git; invalid
// key HTTP 404 degrades to REMOTE_PROVIDER_UNAVAILABLE, file route
// stays). Apps 218->219, supplied stays 144, CATALOG_VERSION stays
// 166. CAT 166 (2026-12-21): +free-acess 1.0/1157 FILE_ONLY
// (.skvoid/.sksrv already registered; SRV3 wrapper reversed, honest
// partial until a real exported sample pins the identity pair).
// Supplied 143->144.
// CAT 165 (2026-12-21): +arthur-vpn 1.15.1/38 (existingBroker free
// networks GET /v1/free + POST /v1/free/connect, complete, 0 sealed;
// coded route needs the user's own activation code) and +jeph-bf-vpn
// 1.2.0/120 SUPPLIED_STATIC (.jpt/jpt:// complete, embedded 2-server
// catalog complete, no live endpoint). Supplied 141->143.
// CAT 164 same tanda: +creeb-vpn (50.6/56 supplied CONNECTED, live
// v3.6 7/280 2154 leaves 0 sealed while server bypassActive; empty
// integrity token, Play Integrity seals it if bypass is turned off;
// .crev already registered, card already counted remote:null) and
// +ayaz-private-vpn (1.0.1026 FILE_ONLY, .ayaz/.bagrani new);
// LinkLayer supplied updated 3.11.2/93 -> 3.12.3/96 (.lnk PROTECTED
// user-password layer). Supplied 139->141.
// CAT 164: +stark-vpn-reloaded (.stk; same tanda static supplied
// card: extracted phone copy only, live VMP-sealed, partial-honest);
// +vpn-lurzavic/the-king-vpn/ssh-t-project/zr-conecta-vpn
// (existingBroker dedicated downloaders, like catnet-vpn);
// same tanda +stm-tunnel (supplied, live 302 partial-honest) and
// +angelonet/silkroad-vpn (existingBroker DTunnel);
// same tanda +boost (existingBroker guest/AES-RSA) and
// +solid-tunnel-vpn (supplied CONNECTED, .solid shared with NUR);
// same tanda +exotic-tunnel-plus (supplied CONNECTED, RENZ modo 0/1,
// catalog token only via secretQuery env, never in git).
if(document.schemaVersion!==1||document.apps.length!==168||
   new Set(document.apps.map(x=>x.id)).size!==168)throw Error("INTEGRATION_INVENTORY_INVALID");
export const SUPPLIED_INTEGRATIONS=Object.freeze(document.apps.map(x=>Object.freeze(x)));
const byId=new Map(SUPPLIED_INTEGRATIONS.map(x=>[x.id,x]));
export const SUPPLIED_CATALOG_ITEMS=Object.freeze(SUPPLIED_INTEGRATIONS
 .filter(x=>x.requests.length||x.existingBroker||x.staticCatalog||Object.hasOwn(PENDING_CATALOGS,x.id))
 .map(x=>Object.freeze({id:x.id,name:x.name,icon:x.icon,remote:x.requests.length||x.existingBroker||x.staticCatalog?x.id:null})));
export const suppliedProviderIds=()=>SUPPLIED_INTEGRATIONS.filter(x=>x.requests.length||x.staticCatalog).map(x=>x.id);
// Static supplied catalogs (CAT 164 Stark): no download request exists.
// The broker hands the worker this fixed marker only; the worker reads
// the extracted copy bundled with the app decoder. Nothing is fetched,
// no env/token configures it, and it never refreshes by itself: a new
// copy is installed manually with a new catalog delivery.
export const suppliedStaticCatalog=id=>byId.get(id)?.staticCatalog===true;
export const suppliedStaticMarker=id=>Buffer.from(JSON.stringify(
 {kind:"spdecode-supplied-static-v1",providerId:id}));
function credential(id,request,env){
 const value=env[(request.secretHeader??request.secretQuery).env];
 if(value!==undefined&&value!=="")return value;
 return id==="dtunnel-mod"?DEFAULT_DTUNNEL_REQUEST_ID:undefined;
}
export function suppliedProviderConfigured(id,env=process.env){
 const item=byId.get(id);if(item?.staticCatalog)return true;
 if(!item?.requests.length)return false;
 // Kays VPN (CAT 161): four env values, checked in kays-protocol.mjs.
 if(item.requests.some(r=>r.kaysRpc))return kaysConfigured(env);
 // Free Acess (CAT 166): panel origin + access key in env only.
 if(item.requests.some(r=>r.freeAcessSecureMain))return freeAcessConfigured(env);
 // TECHPLUG VPN (CAT 167 same tanda): operator code in env only.
 if(item.requests.some(r=>r.techplugActivation))return techplugConfigured(env);
 // Singapore Plus (CAT 169): HMAC secret in env only.
 if(item.requests.some(r=>r.singaporeSigned))return singaporePlusConfigured(env);
 return item.requests.every(r=>{
  if(!r.secretHeader&&!r.secretQuery)return true;
  const value=credential(id,r,env);
  if(typeof value!=="string")return false;
  // secretQuery tokens travel in the URL: strict unreserved charset,
  // fail closed otherwise. secretHeader keeps its historic charset.
  return r.secretQuery?/^[A-Za-z0-9._~-]{8,256}$/.test(value)
                      :/^[\x21-\x7e]{1,512}$/.test(value);});
}
export function suppliedRequests(id,env=process.env,options={}){
 const item=byId.get(id);if(!item?.requests.length)throw Error("UNSUPPORTED_FORMAT");
 if(!suppliedProviderConfigured(id,env))throw Error("REMOTE_NOT_CONFIGURED");
 return item.requests.map(r=>{
  // Kays VPN (CAT 161): catalog RPC body/headers carry env secrets;
  // the broker then runs boot + payload2 per entry (kays-protocol).
  if(r.kaysRpc)return kaysCatalogRequest(env);
  // Free Acess (CAT 166): secure-main URL carries the env access
  // key + derived device_key; built in free-acess-protocol.mjs so
  // neither the panel origin nor the key ever reaches git/catalog.
  if(r.freeAcessSecureMain)return freeAcessCatalogRequest(env);
  // Singapore Plus (CAT 169): first signed POST; the provider broker
  // then runs one remote_session per granted server and packs the
  // opened bundle for the offline worker (secret never in bundle).
  if(r.singaporeSigned)return singaporePlusAppListRequest(env);
  const headers={...r.headers};
  if(r.secretHeader)headers[r.secretHeader.header]=(r.secretHeader.prefix??"")+credential(id,r,env);
  if(r.sessionHeaders)Object.assign(headers,{"X-App-Device":randomUUID().replaceAll("-",""),
   "X-App-Ts":String(Math.floor(Date.now()/1000)),"X-App-Nonce":randomBytes(8).toString("hex")});
  if(r.zarraySignedHeaders){ // SL Tunnel 10.0.0: firma VpsConfigProvider v3 (sin AppCheck: el cliente pasa token null y el servidor responde 200 solo con firma).
   const apiKey="fc045b3a325c1e4f100218705bfeebdec0af9ee7ddbaba81dea125a5f0e72ab6",ts=String(Math.floor(Date.now()/1000)),nonce=randomUUID();
   headers["X-Api-Key"]=apiKey;headers["X-Timestamp"]=ts;headers["X-Nonce"]=nonce;
   headers["X-Signature"]=createHmac("sha256","5cc93a375d89ca241144399202c9e1fd9d1650e954936982e5ae7088e881c564").update(apiKey+"|"+ts+"|"+nonce).digest("hex");}
  if(r.siboProofHeaders){ // SiboVPN 2.0.7 (CAT 158): proof HMAC propio, sin Play Integrity/AppCheck; el material embebido es el mismo del script operativo Sibo_VPN.py (repo privado). El contexto device|nonce viaja en el bundle al bridge offline para abrir el sobre ENV2.
   const shards=[[0x9a,0x3f,0xd4,0x62,0x18,0xe7,0x5c,0xb1,0x49,0xc3,0x76,0x0e,0xfa,0x85,0x2d,0x6b],
    [0x4c,0xe1,0x27,0x9b,0x65,0x10,0x8f,0x3a,0xd8,0x52,0xa4,0x71,0x09,0xce,0xb3,0x46],
    [0x73,0x1d,0x88,0x4f,0xc2,0x96,0x3b,0xe5,0x12,0x6a,0xdf,0x24,0x81,0x57,0x0c,0xae]];
   const derived=Buffer.alloc(32);
   for(let i=0;i<16;i++){const a=shards[0][i],b=shards[1][15-i],cc=shards[2][(5*i+7)&15];
    let v=a^b;v=((v<<3)|(v>>5))&0xff;derived[i]=v^cc^((29*i+0x63)&0xff);
    derived[i+16]=((a+cc)&0xff)^((b<<2)&0xff)^0x9e;}
   const master=createHash("sha256").update(Buffer.concat([derived,Buffer.from("SIBOVPN::TRANSPORT::V2")])).digest();
   const device=env.SPDECODE_SIBOVPN_DEVICE_ID||"SIBO-SPDECODE-0001";
   const cert="bc3b59bca117205c5fde8ad2c538ee320e423a1439b00e0f5bd61b249f885dc6";
   const ts=String(Date.now()),nonce=randomBytes(16).toString("hex");
   const path=new URL(r.url).pathname;
   Object.assign(headers,{"Content-Type":"application/json","x-device-id":device,
    "x-sibo-sec":"2","x-sibo-ts":ts,"x-sibo-nonce":nonce,"x-sibo-cert":cert,
    "x-sibo-proof":createHmac("sha256",master)
     .update(`SIBOVPN_PROOF_V2|${r.method}|${path}|${device}|${ts}|${nonce}|${cert}`).digest("hex")});}
  // CREEB VPN 50.6 (CAT 164 same tanda): the app POSTs a fresh nonce
  // and diagnostics with its Play Integrity token; the server today
  // answers with bypassActive:true and accepts the empty token
  // (live v3.6, 7 servers/280 tweaks, 2154 leaves, 0 sealed). If the
  // vendor turns bypass off, a valid Play Integrity token is required
  // and this route fails closed instead of inventing one.
  if(r.homeTunnelSigned){ // Home Tunnel VPN 1.7 (CAT 172): app HMAC
   // signature + client-chosen enc key; material embedded in the APK.
   const secret="HOME_VPN_PRO_APP_SIGNATURE_SECRET_2026!";
   const cert="51249BEDE2FC2BD2C7E091708316E2FA7FE0412BD482BF64E5CE1A08BA576114";
   const ts=String(Math.floor(Date.now()/1000));
   headers["X-App-Timestamp"]=ts;
   headers["X-App-Signature"]=createHmac("sha256",secret)
    .update(`${secret}:${ts}:${cert}`).digest("hex");
   headers["X-App-Enc-Key"]="x0m3XyZ!9@kV#pQ2$p70";
   headers["X-App-Device-ID"]="0".repeat(32);}
  let body=r.body?Buffer.from(r.body):null;
  if(r.creebManifest)body=Buffer.from(JSON.stringify({
   integrityToken:"",
   nonce:randomBytes(16).toString("base64"),
   packageName:"com.creebtunnel.vpn",
   diagnostics:{eventId:randomUUID(),appVersion:"50.6",appBuild:"56",
    androidSdk:35,deviceModel:"Android",clientStage:"request_sent"}}));
  let url=r.url;
  if(id==="chido-tunnel"&&options.chidoHwid){
   if(!/^[0-9a-f]{16}$/.test(options.chidoHwid))throw Error("INVALID_REQUEST");
   const parsed=new URL(url);parsed.searchParams.set("hwid",options.chidoHwid);
   url=parsed.href;}
  if(r.secretQuery){const parsed=new URL(url);
   parsed.searchParams.set(r.secretQuery.param,credential(id,r,env));
   url=parsed.href;}
  return {name:r.name,url,agent:r.agent,headers,method:r.method,body,
   followUrlUpdater:r.followUrlUpdater===true};
 });
}
export function packSuppliedCatalog(id,sources){
 const item=byId.get(id);
 if(!item||Object.keys(sources).length!==item.requests.length||
    item.requests.some(r=>!Buffer.isBuffer(sources[r.name])||!sources[r.name].length))
  throw Error("REMOTE_RESPONSE_INVALID");
 if(item.requests.length===1)return sources[item.requests[0].name];
 const bytes=Buffer.from(JSON.stringify({kind:"spdecode-supplied-catalog-v1",providerId:id,
  sources:Object.fromEntries(item.requests.map(r=>[r.name,sources[r.name].toString("base64")]))}));
 if(bytes.length>8*1024*1024)throw Error("REMOTE_TOO_LARGE");
 return bytes;
}
