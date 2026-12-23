/** Guruz family (tekidoer STGCM) url_updater following, CAT 168.
 *
 * The catalog document itself carries `url_updater`: the address the
 * app will fetch next time. The vendor moved repos twice
 * (conf -> edd -> ama) and each frozen copy points at itself, so a
 * fixed URL silently serves a stale catalog forever (Guruz Tunnel
 * served 1.1 while the app was on 7.7). Following the field keeps
 * the broker on the vendor's current repo without a new delivery.
 *
 * Safety: the updater is only ever followed when it is an exact
 * https://raw.githubusercontent.com/guruzgh-ed/<repo>/refs/heads/
 * main/<same-file>.js URL. Anything else is ignored and the
 * already-downloaded catalog is served. Keys below are the public
 * app-wide format constants already published in the decoders
 * (decoders/Python/apps/Guruz_*), not account credentials.
 */
import {createDecipheriv} from "node:crypto";

const FAMILY=Object.freeze({
 "guruz-tunnel":{suffix:"GT",file:"gt.js",keys:{
  3:"de5b89d87680896970f30e4f1a3e79146cbdd8c0b0af4704c362db6430307903",
  2:"b9c29a0285f6f05f77a6500f58b22852214135d6e051782df6c56d694d242cf1"}},
 "guruz-vpn":{suffix:"GV",file:"gv.js",keys:{
  3:"b1445529ff46895824aeae1874b403278b63c690fb8046c2df5aa3393e5346c4",
  2:"77cb41f2a7aeb59ef152d7e374c8014e37b5c6ce04a84e2437c3bd722e176476"}},
 "vc-vpn":{suffix:"VC",file:"vc.js",keys:{
  3:"9abd5c173bddce3230bb429bf22c00c2730c9895015d3e568b459112efaa91be",
  2:"8a759c0e65b3126fac63995288f035f6fd58dd59cd7ecc5595e097f17a48a617"}},
 "tunelguard-vpn":{suffix:"TG",file:"tg.js",keys:{
  3:"be5e019c282ee3789de4aaf2c5264ab1309dbb41f6c7f1e973677e1fc2f8cb22",
  2:"c09300e6f86c0e11c9bf709289481023d57655095bf2b7452204bb2e3d623ede"}},
});
export const guruzFamily=id=>Object.hasOwn(FAMILY,id);

// r95 string obfuscation shared by the family (UTF-16 code units,
// cycle XOR 30482 / 14551 / 22566 / bitwise NOT). Self-inverse.
const MASKS=[30482,14551,22566,null];
function r95(text){
 let out="";
 for(let i=0;i<text.length;i++){
  const unit=text.charCodeAt(i),mask=MASKS[i%4];
  out+=String.fromCharCode(mask===null?(~unit)&0xffff:unit^mask);
 }
 return out;
}

// Extract and validate the next catalog URL from a downloaded
// STGCM envelope. Returns the URL string to follow, or null when
// the document points at the current URL, carries no usable
// updater, or fails to open (the worker still validates the
// catalog itself; a bad envelope must not break the download).
export function guruzNextUrl(id,bytes,currentUrl){
 const family=FAMILY[id];
 if(!family||!Buffer.isBuffer(bytes))return null;
 try{
  const text=bytes.toString("utf8").trim();
  const match=new RegExp(`^STGCM([23])\\.${family.suffix}\\.([A-Za-z0-9_-]+)\\.([A-Za-z0-9_-]+)$`).exec(text);
  if(!match)return null;
  const [,version,ivPart,ctPart]=match;
  const iv=Buffer.from(ivPart,"base64url"),raw=Buffer.from(ctPart,"base64url");
  if(iv.length!==12||raw.length<17)return null;
  const decipher=createDecipheriv("aes-256-gcm",Buffer.from(family.keys[version],"hex"),iv);
  decipher.setAAD(Buffer.from(`STGCM${version}.${family.suffix}.`));
  decipher.setAuthTag(raw.subarray(raw.length-16));
  const plain=Buffer.concat([decipher.update(raw.subarray(0,raw.length-16)),decipher.final()]);
  const document=JSON.parse(plain.toString("utf8"));
  if(typeof document?.url_updater!=="string"||!document.url_updater)return null;
  const candidate=document.url_updater.startsWith("https://")
    ?document.url_updater:r95(document.url_updater);
  const url=new URL(candidate);
  const path=new RegExp(`^/guruzgh-ed/[A-Za-z0-9._-]+/refs/heads/main/${family.file.replace(".","\\.")}$`);
  if(url.protocol!=="https:"||url.hostname!=="raw.githubusercontent.com"||
     url.port||url.username||url.password||url.search||url.hash||
     !path.test(url.pathname))return null;
  return url.href===currentUrl?null:url.href;
 }catch{return null;}
}
