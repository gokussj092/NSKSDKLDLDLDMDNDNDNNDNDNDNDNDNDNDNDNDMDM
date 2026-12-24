/** VPN - 2027 1.1.1/code11 (CAT 169) signed session-config protocol.
 *
 * The app has no server list: on connect it GETs one ephemeral Xray
 * session config from https://boot.fastun.us/v1/config/sz0e with
 * uid=<uuid>&token=base64("<ts>:<nonceHex>:<hmacSha256Hex>"), signed
 * with the HMAC secret embedded in the APK. That secret lives only in
 * protected server env SPDECODE_VPN2027_HMAC_SECRET (never git,
 * catalog, bundle or logs); SPDECODE_VPN2027_UID optionally pins the
 * server's own uid (fresh UUID otherwise, like a new install).
 * Without the secret the card stays decodeEnabled=false (fail-closed).
 * The binary reply (MD5 trailer + AES-128-CBC) is opened offline by
 * the worker decoder. Live 2026-12-24: HTTP 200, 3264 B, 74 leaves,
 * 2 real outbounds (S0 http + S1 vless/reality), 0 sealed; honest
 * partial "(Parcial)": one ephemeral session config, S0 port rotates
 * per download, not a selectable server catalog.
 */
import {createHmac,randomBytes,randomUUID} from "node:crypto";

export const VPN2027_URL="https://boot.fastun.us/v1/config/sz0e";
export const VPN2027_AGENT="Dalvik/2.1.0 (Linux; U; Android 14)";

export function vpn2027Configured(env=process.env){
 return typeof env.SPDECODE_VPN2027_HMAC_SECRET==="string"&&
  /^[!-~]{8,256}$/.test(env.SPDECODE_VPN2027_HMAC_SECRET);
}
export function vpn2027SignedRequest(env=process.env,
    {ts=Math.floor(Date.now()/1000),nonceHex=null,uid=null}={}){
 if(!vpn2027Configured(env))throw Error("REMOTE_NOT_CONFIGURED");
 const nonce=nonceHex??randomBytes(16).toString("hex");
 if(!/^[0-9a-f]{32}$/.test(nonce)||!Number.isSafeInteger(ts))
  throw Error("REMOTE_RESPONSE_INVALID");
 const id=uid??(/^[0-9a-f-]{36}$/i.test(env.SPDECODE_VPN2027_UID||"")
  ?env.SPDECODE_VPN2027_UID:randomUUID());
 const signature=createHmac("sha256",env.SPDECODE_VPN2027_HMAC_SECRET)
  .update(`${ts}:${nonce}`,"utf8").digest("hex");
 const token=Buffer.from(`${ts}:${nonce}:${signature}`,"utf8")
  .toString("base64");
 const url=new URL(VPN2027_URL);
 url.searchParams.set("uid",id);url.searchParams.set("token",token);
 return {name:"servers",url:url.href,agent:VPN2027_AGENT,method:"GET",
  headers:{Accept:"application/json"},body:null};
}
