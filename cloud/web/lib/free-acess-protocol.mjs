/** Free Acess 1.0/code1157 (CAT 166) secure-main live protocol.
 *
 * The app's online mode talks to its official panel with the user's
 * own online access key. Both the panel origin and that key are
 * operator secrets and live only in protected server env (never in
 * git, the public catalog, the worker bundle result or logs):
 *   SPDECODE_FREE_ACESS_PANEL_URL   https origin of the panel
 *   SPDECODE_FREE_ACESS_ACCESS_KEY  online access key (UUID)
 * The device_key is derived exactly like the app (VOIDPRO V2) from
 * the package, a fixed synthetic android id (the server's own, never
 * any user's phone id) and the public signing-certificate SHA-256.
 * The offline worker recomputes the same device_key to open the
 * AES-256-GCM envelope, so no secret rides in the bundle. An invalid
 * or revoked key answers HTTP 404 {ok:false}: the broker surfaces
 * REMOTE_PROVIDER_UNAVAILABLE (honest degrade, no invented catalog,
 * no partial-empty document) and the file route stays available.
 */
import {createHash} from "node:crypto";

export const FREE_ACESS_AGENT="SocksRevive/secure-online-native";
export const FREE_ACESS_PACKAGE="com.freeacess.apk";
export const FREE_ACESS_SYNTHETIC_ANDROID_ID="0123456789abcdef";
const FREE_ACESS_CERT_SHA256=
 "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc";
const UUID_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function freeAcessDeviceKey(){
 return createHash("sha256").update(
  `VOIDPRO_ONLINE_DEVICE_KEY_1_V2|${FREE_ACESS_PACKAGE}|`+
  `${FREE_ACESS_SYNTHETIC_ANDROID_ID}|${FREE_ACESS_CERT_SHA256}`,
  "utf8").digest("hex");
}
function panelOrigin(env){
 const raw=env.SPDECODE_FREE_ACESS_PANEL_URL;
 if(typeof raw!=="string"||!raw||raw.length>256)return null;
 let url;try{url=new URL(raw);}catch{return null;}
 if(url.protocol!=="https:"||url.port||url.username||url.password||
    url.search||url.hash||(url.pathname!=="/"&&url.pathname!=="")||
    !/^[a-z0-9.-]+$/i.test(url.hostname)||!url.hostname.includes("."))
  return null;
 return url.origin;
}
export function freeAcessConfigured(env=process.env){
 return panelOrigin(env)!==null&&
  typeof env.SPDECODE_FREE_ACESS_ACCESS_KEY==="string"&&
  UUID_RE.test(env.SPDECODE_FREE_ACESS_ACCESS_KEY);
}
export function freeAcessCatalogRequest(env=process.env){
 if(!freeAcessConfigured(env))throw Error("REMOTE_NOT_CONFIGURED");
 const url=new URL(panelOrigin(env)+"/api/mobile/config/secure-main");
 url.searchParams.set("key",env.SPDECODE_FREE_ACESS_ACCESS_KEY);
 url.searchParams.set("device_key",freeAcessDeviceKey());
 url.searchParams.set("v","2");
 return {name:"servers",url:url.href,agent:FREE_ACESS_AGENT,
  method:"GET",body:null,
  headers:{Accept:"application/json","X-Secure-Online":"2"}};
}
