/** Speicers Pro VPN 104.1.29/code132 (CAT 161) signed catalog feed.
 *
 * The current app no longer reads the legacy GitHub catalog: it GETs
 * the fixed signed manifest below, verifies the RSA-3072/SHA256
 * signature with the public key embedded in the APK (public material,
 * also in the Python decoder), then GETs the exact SPCF1 file the
 * manifest binds by version/size/SHA-256. This module mirrors that
 * manifest half; the offline Python worker re-verifies the manifest
 * and opens the SPCF1 file (signature + AES-256-GCM + every field),
 * checking Version/count equality before serving anything.
 * No account, session, Play Integrity or secret is involved.
 */
import {createHash,createPublicKey,verify} from "node:crypto";

export const SPEICERS_ORIGIN="https://gen.spei.click";
export const SPEICERS_MANIFEST_URL=SPEICERS_ORIGIN+"/updates/servers.json";
export const SPEICERS_AGENT="Dalvik/2.1.0";
export const SPEICERS_MANIFEST_MAX=16000;
export const SPEICERS_FILE_MAX=3000000;
const SPEICERS_PUBLIC_KEY_DER="MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA3AjjZkkCkznJzdy9YO7fPQUCaE7FrWnQeazmI7uMt6CrPL4XwXIYQDu+WSAKyQUkfCRrDnWBDYZac4cHjqxnYLyu/gaFvjIu6VAqq/GwZ3RzK586ST+AIH4nT++BnHQOzh9uciEhUM6xuZfGh2XJm+51WCytP0tijSKglw37O+WIK6+fwbvtS1UJYLsDSmfbzRFO8wX3iD5H65XouYC7sl2YfYz7IKFYnI6wzz3R6JbobGg8g52T31kR1cPmDc7rHZuz2btOrV44Nmm5UmpA78oGdtfTiIzEBSNXBOuP/AbCpu7J/Xly75FfjG2HSUBFS3OoMkvYoIT1rkLndahMJEsTJPXlxyehZZXGWYTy8uYlmnjCCdMLKuxLdKjs/STpDuHF2U41DR/r90cRwNZ2gkRquahG0VO8XLR1VrUUosdN5iETOXjA3Yhgd4zzIgy2bx29Dg2cPhs0zrqYyecQGvfONeKYflVRQajyUNXpPsw9mLQRJc6I2OjVtsTrcLt1AgMBAAE=";

function invalid(){throw Error("REMOTE_RESPONSE_INVALID");}

export function speicersParseManifest(data,publicKeyDer=SPEICERS_PUBLIC_KEY_DER){
  if(!Buffer.isBuffer(data)||!data.length||data.length>SPEICERS_MANIFEST_MAX)invalid();
  let outer;try{outer=JSON.parse(data.toString("utf8"));}catch{invalid();}
  if(!outer||typeof outer!=="object"||Array.isArray(outer)||
     outer.alg!=="RS256"||typeof outer.payload!=="string"||
     !/^[A-Za-z0-9_-]+$/.test(outer.payload)||outer.payload.length>800000||
     typeof outer.signature!=="string"||
     !/^[A-Za-z0-9_-]+={0,2}$/.test(outer.signature))invalid();
  let ok=false;
  try{
    const key=createPublicKey({key:Buffer.from(publicKeyDer,"base64"),
      format:"der",type:"spki"});
    ok=verify("sha256",Buffer.from(outer.payload,"ascii"),key,
      Buffer.from(outer.signature,"base64url"));
  }catch{invalid();}
  if(!ok)invalid();
  let payload;
  try{payload=JSON.parse(Buffer.from(outer.payload,"base64url").toString("utf8"));}
  catch{invalid();}
  if(!payload||typeof payload!=="object"||Array.isArray(payload)||
     payload.v!==1||payload.app!=="netfree.mx.store"||
     payload.kind!=="server_update"||payload.origin!==SPEICERS_ORIGIN||
     payload.format!=="SPCF1"||payload.min_app_code!==121||
     typeof payload.version!=="string"||
     !/^[1-9][0-9]{0,9}$/.test(payload.version)||
     Number(payload.version)>2147483647||
     typeof payload.sha256!=="string"||!/^[0-9a-f]{64}$/.test(payload.sha256)||
     !Number.isSafeInteger(payload.size)||payload.size<1||
     payload.size>SPEICERS_FILE_MAX||
     !Number.isSafeInteger(payload.count)||payload.count<0||
     payload.count>10000||
     payload.url!==SPEICERS_ORIGIN+"/updates/servers/"+payload.version+
       "/"+payload.sha256+".png")invalid();
  return payload;
}

export function speicersVerifyFile(manifest,data){
  if(!Buffer.isBuffer(data)||data.length!==manifest.size||
     data.length>SPEICERS_FILE_MAX||
     !data.subarray(0,6).equals(Buffer.from("SPCF1\n"))||
     createHash("sha256").update(data).digest("hex")!==manifest.sha256)
    invalid();
  return data;
}

/** Pack manifest+file for the offline worker (Halcon/Sibo precedent):
 * the worker re-verifies both signatures and the Version/count
 * binding, so a swapped file can never be served. */
export function speicersPackBundle(manifestBytes,fileBytes){
  return Buffer.from(JSON.stringify({kind:"spdecode-speicers-catalog-v1",
    manifest:manifestBytes.toString("base64"),
    body:fileBytes.toString("base64")}));
}
