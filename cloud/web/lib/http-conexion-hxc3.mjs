/** HTTP Conexión 1.4.6/code146 HXC3 catalog (CAT 169 same tanda).
 *
 * The live catalog is now a single signed/sealed file
 * (catalog_v3.hxc3 on raw.githubusercontent.com, mirrored on jsDelivr;
 * Firebase Remote Config ockla_url currently points at the same file):
 * header "HXC3" + u16 version 3 + u32 catalog version, salt 32,
 * nonce 12, AES-256-GCM ciphertext (AAD = first 54 bytes) and a
 * trailing Ed25519 signature over everything before it. Key material:
 * PBKDF2-HMAC-SHA256(master, salt, 120000, 32) then HKDF-SHA256 with
 * salt = file salt and info "HXC3|v3|" + u32be(catalogVersion) + "|" +
 * appBindingSecret + "|" + expectedReleaseCert. Plaintext is gzip JSON
 * {Version, ReleaseNotes, Servers[]}; per-server fields still carry
 * the legacy authenticated GCM layer the Python decoder opens.
 *
 * The native material (CrisSecNative/libcrissec.so, recovered
 * statically) lives only in protected server env
 * SPDECODE_HTTP_CONEXION_HXC3_SECRET (base64 JSON with base64
 * master/binding/cert/ed25519; never git, catalog, bundle or logs).
 * Without it the card stays decodeEnabled=false (fail-closed,
 * Singapore Plus pattern). Live 2026-12-24: catalog v157, 308
 * servers, 14178 leaves, 3223 GCM fields opened + 2 plaintext
 * ServerIP (AmneziaWG/Slipstream), 0 sealed.
 */
import {createDecipheriv,createHmac,createPublicKey,pbkdf2Sync,verify as edVerify} from "node:crypto";
import {gunzipSync} from "node:zlib";

export const HTTP_CONEXION_HXC3_SOURCE=
 "https://raw.githubusercontent.com/soportecrisdev/Gen/main/catalog_v3.hxc3";
const MAX_HXC3_BYTES=8*1024*1024;
const MAX_PLAIN_BYTES=8*1024*1024;

function b64(value,length){
 if(typeof value!=="string"||value.length>4096)return null;
 let bytes;
 try{bytes=Buffer.from(value,"base64");}catch{return null;}
 if(bytes.length!==length||bytes.toString("base64")!==value)return null;
 return bytes;
}
export function httpConexionHxc3Secrets(env=process.env){
 const raw=env?.SPDECODE_HTTP_CONEXION_HXC3_SECRET;
 if(typeof raw!=="string"||!raw||raw.length>8192)return null;
 let doc;
 try{doc=JSON.parse(Buffer.from(raw,"base64").toString("utf8"));}catch{return null;}
 if(!doc||typeof doc!=="object"||Array.isArray(doc))return null;
 const master=b64(doc.master,48),binding=b64(doc.binding,32),
  cert=b64(doc.cert,32),ed25519=b64(doc.ed25519,32);
 if(!master||!binding||!cert||!ed25519)return null;
 return Object.freeze({master,binding,cert,ed25519});
}
export function httpConexionHxc3Configured(env=process.env){
 return httpConexionHxc3Secrets(env)!==null;
}
export function isHttpConexionHxc3(bytes){
 return Buffer.isBuffer(bytes)&&bytes.length>54+64&&
  bytes.subarray(0,4).toString("latin1")==="HXC3";
}
function hkdfSha256(ikm,salt,info){
 const prk=createHmac("sha256",salt).update(ikm).digest();
 return createHmac("sha256",prk)
  .update(Buffer.concat([info,Buffer.from([1])])).digest();
}
/** Open one HXC3 catalog; returns the gunzipped JSON bytes. */
export function decryptHttpConexionHxc3(bytes,env=process.env){
 const secrets=httpConexionHxc3Secrets(env);
 if(!secrets)throw Error("REMOTE_NOT_CONFIGURED");
 if(!isHttpConexionHxc3(bytes)||bytes.length>MAX_HXC3_BYTES)
  throw Error("INVALID_HTTP_CONEXION_CATALOG");
 const format=bytes.readUInt16BE(4),version=bytes.readUInt32BE(6);
 if(format!==3||version<1)throw Error("INVALID_HTTP_CONEXION_CATALOG");
 const der=Buffer.concat([
  Buffer.from("302a300506032b6570032100","hex"),secrets.ed25519]);
 const pub=createPublicKey({key:der,format:"der",type:"spki"});
 if(!edVerify(null,bytes.subarray(0,bytes.length-64),pub,
   bytes.subarray(bytes.length-64)))
  throw Error("INVALID_HTTP_CONEXION_CATALOG");
 const salt=bytes.subarray(10,42),nonce=bytes.subarray(42,54),
  ct=bytes.subarray(54,bytes.length-64),aad=bytes.subarray(0,54);
 const versionBe=Buffer.alloc(4);versionBe.writeUInt32BE(version);
 const info=Buffer.concat([Buffer.from("HXC3|v3|","utf8"),versionBe,
  Buffer.from("|","utf8"),secrets.binding,Buffer.from("|","utf8"),
  secrets.cert]);
 const ikm=pbkdf2Sync(secrets.master,salt,120000,32,"sha256");
 const key=hkdfSha256(ikm,salt,info);
 const decipher=createDecipheriv("aes-256-gcm",key,nonce);
 decipher.setAAD(aad);
 decipher.setAuthTag(ct.subarray(ct.length-16));
 let plain;
 try{
  plain=Buffer.concat([decipher.update(ct.subarray(0,ct.length-16)),
   decipher.final()]);
 }catch{throw Error("INVALID_HTTP_CONEXION_CATALOG");}
 const json=gunzipSync(plain,{maxOutputLength:MAX_PLAIN_BYTES});
 let doc;
 try{doc=JSON.parse(json.toString("utf8"));}
 catch{throw Error("INVALID_HTTP_CONEXION_CATALOG");}
 if(!doc||typeof doc!=="object"||Array.isArray(doc)||
   String(doc.Version)!==String(version)||!Array.isArray(doc.Servers)||
   !doc.Servers.length||
   doc.Servers.some(row=>!row||typeof row!=="object"||
     Array.isArray(row)||typeof row.Name!=="string"||!row.Name)||
   (Object.hasOwn(doc,"ReleaseNotes")&&
     typeof doc.ReleaseNotes!=="string"))
  throw Error("INVALID_HTTP_CONEXION_CATALOG");
 return json;
}
/** Bundle for the offline worker: opened outer JSON only, no secret.
 * Per-server GCM fields stay sealed until the Python decoder. */
export function packHttpConexionHxc3Catalog(jsonBytes){
 if(!Buffer.isBuffer(jsonBytes)||!jsonBytes.length||
   jsonBytes.length>MAX_PLAIN_BYTES)
  throw Error("INVALID_HTTP_CONEXION_CATALOG");
 const result=Buffer.from(JSON.stringify({
  kind:"spdecode-http-conexion-hxc3-v2",
  catalogBase64:jsonBytes.toString("base64")}));
 if(result.length>MAX_HXC3_BYTES)
  throw Error("HTTP_CONEXION_BUNDLE_TOO_LARGE");
 return result;
}
