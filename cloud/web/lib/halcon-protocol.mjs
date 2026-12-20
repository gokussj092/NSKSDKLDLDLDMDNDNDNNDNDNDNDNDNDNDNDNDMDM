/** Build1442 v2 updater protocol. Secrets remain server-side and are never logged. */
import {createHash} from "node:crypto";
export const HALCON_SOURCE="https://panel-apk.viofull.com/api_v2_get_config_prod.php";
export function halconConfigured(env=process.env){
return typeof env.SPDECODE_HALCON_REQUEST_SECRET==="string" &&
    env.SPDECODE_HALCON_REQUEST_SECRET.length===64 &&
    /^[!-~]{64}$/.test(env.SPDECODE_HALCON_REQUEST_SECRET) &&
typeof env.SPDECODE_HALCON_CATALOG_PASSWORD==="string" &&
    env.SPDECODE_HALCON_CATALOG_PASSWORD.length===128 &&
    /^[!-~]{64}[0-9A-F]{64}$/.test(env.SPDECODE_HALCON_CATALOG_PASSWORD);
}
export function halconRequest(env=process.env,timestamp=Math.floor(Date.now()/1000)){
  if(!halconConfigured(env))throw Error("REMOTE_NOT_CONFIGURED");
  if(!Number.isSafeInteger(timestamp)||timestamp<0||timestamp>999999999999)throw Error("INVALID_TIMESTAMP");
  const stamp=String(timestamp);
  const signature=createHash("sha256").update(stamp+env.SPDECODE_HALCON_REQUEST_SECRET,"utf8").digest("hex");
  // Same fields the app sends when it cannot obtain a Play Integrity
  // token; the v2 endpoint answers the full catalog with that status
  // (verified live on build1442). No token is fabricated.
  return {timestamp:stamp,
    headers:{"Content-Type":"application/x-www-form-urlencoded","X-Auth-Hash":signature,
    "X-Timestamp":stamp,"X-App-ID":"HalconRNet_2026","X-HWID":"unknown",
    "X-Play-Integrity-Token":"","X-Integrity-Status":"pi_error",
    "X-Integrity-Error":"PI_UNKNOWN","X-Integrity-Msg":"Sin resultado",
    "X-App-Version":"5.0.6(1442)","X-Vpn-Active":"0"},
    body:Buffer.from(new URLSearchParams({hash:signature,timestamp:stamp,
      integrity_status:"pi_error",integrity_error:"PI_UNKNOWN",
      integrity_msg:"Sin resultado",app_version:"5.0.6(1442)",
      vpn_active:"0"}).toString())};
}
