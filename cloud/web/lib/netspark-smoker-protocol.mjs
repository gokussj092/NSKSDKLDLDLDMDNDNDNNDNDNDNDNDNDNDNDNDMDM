/** Net Spark x Smoker (NetSpark-SocksIP) 15.14.11/131, CAT 176.
 * Live catalog flow of com.newtoolsworks.sockstunnel, all on ONE
 * keep-alive connection: proxy8/rec4 are bound to the client IP ref8
 * embedded, so a changed egress IP yields 403 "BAD IP ADDRESS<epoch>".
 *   GET  https://servers.newtoolsworks.com/ref8.php   -> [[9 strings] x N]
 *   GET  /proxy8.php?i=QueryEscape(arr[1])            -> expiration epoch
 *   POST /rec4.php  i=aes256(parts[1])&lk=aes256(parts[0]+"-"+parts[2])
 *        parts = aes256-Decrypt(arr[3]).split("-")    -> aes256 [server, pw]
 * aes256 = OpenSSL Salted__ AES-256-CBC, EVP_BytesToKey(MD5), embedded
 * password. The broker only transports and derives the follow-up
 * parameters; the offline worker opens every field for the result.
 */
import {createCipheriv,createDecipheriv,createHash,randomBytes} from "node:crypto";

export const NETSPARK_SMOKER_HOST="servers.newtoolsworks.com";
export const NETSPARK_SMOKER_AGENT="Go-http-client/2.0";
const AES256_PASSWORD=Buffer.from("6348597125469735","utf8");

function evpKeyIv(password,salt){
 const chunks=[];let prev=Buffer.alloc(0),total=0;
 while(total<48){
  prev=createHash("md5").update(Buffer.concat([prev,password,salt])).digest();
  chunks.push(prev);total+=prev.length;
 }
 const material=Buffer.concat(chunks);
 return {key:material.subarray(0,32),iv:material.subarray(32,48)};
}
export function netsparkAes256Decrypt(text){
 const raw=Buffer.from(String(text),"base64");
 if(raw.length<32||raw.subarray(0,8).toString("utf8")!=="Salted__")
  throw Error("REMOTE_RESPONSE_INVALID");
 const {key,iv}=evpKeyIv(AES256_PASSWORD,raw.subarray(8,16));
 const decipher=createDecipheriv("aes-256-cbc",key,iv);
 return Buffer.concat([decipher.update(raw.subarray(16)),decipher.final()])
  .toString("utf8");
}
export function netsparkAes256Encrypt(text){
 const salt=randomBytes(8);
 const {key,iv}=evpKeyIv(AES256_PASSWORD,salt);
 const cipher=createCipheriv("aes-256-cbc",key,iv);
 const body=Buffer.concat([cipher.update(Buffer.from(text,"utf8")),cipher.final()]);
 return Buffer.concat([Buffer.from("Salted__","utf8"),salt,body])
  .toString("base64");
}
export function netsparkSmokerRef8Request(){
 return {name:"servers",url:`https://${NETSPARK_SMOKER_HOST}/ref8.php`,
  agent:NETSPARK_SMOKER_AGENT,method:"GET",headers:{},body:null};
}
export function netsparkSmokerProxy8Request(token){
 // Go url.QueryEscape: space -> "+", everything non-unreserved escaped.
 const i=encodeURIComponent(token).replaceAll("%20","+")
  .replace(/[!'()*]/g,c=>"%"+c.charCodeAt(0).toString(16).toUpperCase());
 return {url:`https://${NETSPARK_SMOKER_HOST}/proxy8.php?i=${i}`,
  agent:NETSPARK_SMOKER_AGENT,method:"GET",headers:{},body:null};
}
export function netsparkSmokerRec4Request(encrypted){
 const parts=netsparkAes256Decrypt(encrypted).split("-");
 if(parts.length<3)throw Error("REMOTE_RESPONSE_INVALID");
 const body=Buffer.from(new URLSearchParams({
  i:netsparkAes256Encrypt(parts[1]),
  lk:netsparkAes256Encrypt(parts[0]+"-"+parts[2]),
 }).toString(),"utf8");
 return {url:`https://${NETSPARK_SMOKER_HOST}/rec4.php`,
  agent:NETSPARK_SMOKER_AGENT,method:"POST",
  headers:{"Content-Type":"application/x-www-form-urlencoded"},body};
}
export function netsparkSmokerParseRef8(bytes){
 let rows;try{rows=JSON.parse(bytes.toString("utf8"));}
 catch{throw Error("REMOTE_RESPONSE_INVALID");}
 if(!Array.isArray(rows)||!rows.length||rows.length>64||
    rows.some(row=>!Array.isArray(row)||row.length<9||
     row.slice(0,9).some(value=>typeof value!=="string")))
  throw Error("REMOTE_RESPONSE_INVALID");
 return rows.map(row=>row.slice(0,9));
}
export function netsparkSmokerPackBundle(rows,expirations,rec4){
 const bytes=Buffer.from(JSON.stringify({
  kind:"spdecode-netspark-smoker-v1",rows,expirations,rec4}),"utf8");
 if(!bytes.length||bytes.length>8*1024*1024)throw Error("REMOTE_TOO_LARGE");
 return bytes;
}
