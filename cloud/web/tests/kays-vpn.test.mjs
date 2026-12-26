import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import {EventEmitter} from "node:events";
import {createHmac,createCipheriv,randomBytes} from "node:crypto";
import {kaysConfigured,kaysCatalogRequest,kaysPayloadRequest,
 kaysDecryptPayload,kaysParseCatalog,kaysParseBoot,KAYS_CATALOG_URL}
 from "../lib/kays-protocol.mjs";
import {providerEnabled,downloadVpnCatalog} from "../lib/server-vpn-provider.mjs";
import {CATALOG_VERSION,SERVER_VPN_METHODS,iconFor} from "../lib/server-vpn-catalog.mjs";
import {suppliedProviderConfigured,suppliedRequests}
 from "../lib/supplied-integrations.mjs";

const ENV={
 CLOUD_SERVER_VPN_ENABLED:"true",
 SPDECODE_KAYS_API_KEY:"synthetic-kays-api-key-0001",
 SPDECODE_KAYS_APP_KEY:"synthetic-kays-app-key",
 SPDECODE_KAYS_PAYLOAD_SECRET:"ab".repeat(32),
 SPDECODE_KAYS_DEVICE_ID:"ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEF",
};
const SIG="4e4935b5280b11237de88672458447fb36cdf287c38e758467bdd40bdc6293ef";
const PLUG="11111111-1111-4111-8111-111111111111";
const SERVER="22222222-2222-4222-8222-222222222222";
const REQUESTABLE="33333333-3333-4333-8333-333333333333";
function environment(t,extra=ENV){
 for(const [key,value] of Object.entries(extra)){
  const old=process.env[key];process.env[key]=value;
  t.after(()=>{if(old===undefined)delete process.env[key];
   else process.env[key]=old;});
 }
}
function sealPayload(entry,nonce,plain){
 const n=randomBytes(16).toString("hex");
 const ctx=`${ENV.SPDECODE_KAYS_DEVICE_ID}|${entry}|${nonce}|${n}`;
 const base=Buffer.concat([Buffer.from(ENV.SPDECODE_KAYS_PAYLOAD_SECRET,"hex"),
  Buffer.from(SIG,"hex")]);
 const enc=createHmac("sha256",base).update(`e|${ctx}`).digest();
 const mac=createHmac("sha256",base).update(`m|${ctx}`).digest();
 const iv=randomBytes(16);
 const cipher=createCipheriv("aes-256-cbc",enc,iv);
 const ct=Buffer.concat([cipher.update(plain,"utf8"),cipher.final()]);
 const tag=createHmac("sha256",mac)
  .update(Buffer.concat([iv,ct,Buffer.from(n,"hex"),
   Buffer.from(ctx,"utf8")])).digest("hex");
 return Buffer.from(JSON.stringify({v:2,epoch:1,n,
  iv:iv.toString("hex"),ct:ct.toString("hex"),tag}));
}

test("Kays config requires all four env values in app shape",t=>{
 assert.equal(kaysConfigured(ENV),true);
 for(const key of Object.keys(ENV).filter(k=>k.startsWith("SPDECODE_KAYS"))){
  assert.equal(kaysConfigured({...ENV,[key]:""}),false,key);
  const missing={...ENV};delete missing[key];
  assert.equal(kaysConfigured(missing),false,key);
 }
 assert.equal(kaysConfigured({...ENV,
  SPDECODE_KAYS_PAYLOAD_SECRET:"zz".repeat(32)}),false);
 assert.equal(kaysConfigured({...ENV,
  SPDECODE_KAYS_DEVICE_ID:"short"}),false);
 environment(t);
 assert.equal(suppliedProviderConfigured("kays-vpn"),true);
 assert.equal(providerEnabled("kays-vpn"),true);
 assert.equal(SERVER_VPN_METHODS.length,235); // CAT 165: +arthur-vpn/+jeph-bf-vpn; CAT 164 same tanda: CREEB card already counted + Ayaz FILE_ONLY, apps stay 216; CAT 164: +5 apps, same tanda +4 (CrissenHz/STM/ANGELONET/SilkRoad; XUI repeat), same tanda +2 cards (Solid/Boost), same tanda +1 Exotic Tunnel Plus, same tanda +1 Stark static supplied card
 assert.equal(SERVER_VPN_METHODS.some(x=>x.id==="kays-vpn"),true);
 assert.equal(CATALOG_VERSION,174); // CAT 167 +omega-tunnel // CAT 165
 assert.equal(iconFor("kays-vpn").mimeType,"image/png");
 const request=suppliedRequests("kays-vpn")[0];
 assert.equal(request.url,KAYS_CATALOG_URL);
 assert.equal(request.headers.apikey,ENV.SPDECODE_KAYS_API_KEY);
 assert.deepEqual(JSON.parse(request.body.toString()),
  {p_key:ENV.SPDECODE_KAYS_APP_KEY,p_device:ENV.SPDECODE_KAYS_DEVICE_ID});
 assert(!JSON.stringify(SERVER_VPN_METHODS).includes(ENV.SPDECODE_KAYS_API_KEY));
 assert(!JSON.stringify(SERVER_VPN_METHODS).includes(ENV.SPDECODE_KAYS_APP_KEY));
});

test("Kays card stays disabled until env secrets are installed",t=>{
 environment(t,{CLOUD_SERVER_VPN_ENABLED:"true",
  SPDECODE_KAYS_API_KEY:"",SPDECODE_KAYS_APP_KEY:"",
  SPDECODE_KAYS_PAYLOAD_SECRET:"",SPDECODE_KAYS_DEVICE_ID:""});
 assert.equal(providerEnabled("kays-vpn"),false);
 assert.equal(suppliedProviderConfigured("kays-vpn"),false);
});

test("payload2 proof, decrypt, deny and catalog stripping",()=>{
 const {nonce,request}=kaysPayloadRequest(PLUG,ENV,
  {timestamp:1700000000000,nonce:"A".repeat(24)});
 const body=JSON.parse(request.body.toString());
 const proof=createHmac("sha256",
  Buffer.from(ENV.SPDECODE_KAYS_PAYLOAD_SECRET,"hex"))
  .update(`payload|${ENV.SPDECODE_KAYS_DEVICE_ID}|${PLUG}|1700000000000|${nonce}|${SIG}`)
  .digest("hex");
 assert.equal(body.p_proof,proof);
 assert.equal(body.p_sig,SIG);
 const plain="vless://synthetic@example.com:443?security=tls#Synthetic";
 assert.deepEqual(kaysDecryptPayload(sealPayload(PLUG,nonce,plain),
  PLUG,nonce,ENV),{payload:plain});
 assert.deepEqual(kaysDecryptPayload(
  Buffer.from(JSON.stringify({deny:429,msg:"Try again"})),PLUG,nonce,ENV),
  {deny:429,serverTime:null});
 assert.throws(()=>kaysDecryptPayload(
  sealPayload(PLUG,nonce,plain),SERVER,nonce,ENV),
  /REMOTE_RESPONSE_INVALID/);
 const parsed=kaysParseCatalog(Buffer.from(JSON.stringify({
  ads:{banner:"synthetic-ad-id"},
  plugs:[{id:PLUG,name:"Plug"}],servers:[],requestable:[{id:REQUESTABLE}],
  profile:{allowed:true,deviceId:"synthetic-device",
   updateUrl:"https://example.invalid",username:"synthetic"}})));
 assert(!("ads" in parsed));
 assert.deepEqual(parsed.profile,{allowed:true});
 assert.throws(()=>kaysParseCatalog(Buffer.from("{}".replace("}",""))),
  /REMOTE_RESPONSE_INVALID/);
 assert.deepEqual(kaysParseBoot(Buffer.from(JSON.stringify(
  {keys:[{epoch:1,k:Buffer.alloc(32,7).toString("base64")}]}))),
  [{epoch:1,k:Buffer.alloc(32,7).toString("base64")}]);
 assert.equal(kaysCatalogRequest(ENV).url,KAYS_CATALOG_URL);
});

test("broker opens plugs/servers, retries deny 429, never asks requestable",
 async t=>{
 environment(t);
 const calls=[];let plugAttempts=0;
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 t.mock.method(https,"request",(url,options,callback)=>{
  const call={url:url.href,options};calls.push(call);
  const req=new EventEmitter();req.destroy=()=>{};
  req.end=body=>{
   call.body=body;queueMicrotask(()=>{
    let answer;
    if(url.href.endsWith("kv_app_catalog")){
     answer=Buffer.from(JSON.stringify({
      ads:{banner:"synthetic-ad-id"},
      plugs:[{id:PLUG,name:"Plug",kind:"plug"}],
      servers:[{id:SERVER,name:"Server",kind:"server"}],
      requestable:[{id:REQUESTABLE,name:"Requestable",kind:"plug"}],
      profile:{allowed:true,deviceId:"synthetic-device"}}));
    }else if(url.href.endsWith("kv_app_boot")){
     answer=Buffer.from(JSON.stringify({keys:[{epoch:1,
      k:Buffer.alloc(32,7).toString("base64")}]}));
    }else if(url.href.endsWith("kv_app_payload2")){
     const sent=JSON.parse(body.toString());
     assert.notEqual(sent.p_entry,REQUESTABLE);
     if(sent.p_entry===PLUG&&++plugAttempts===1){
      answer=Buffer.from(JSON.stringify({deny:429,msg:"Try again"}));
     }else{
      answer=sealPayload(sent.p_entry,sent.p_nonce,
       "vless://synthetic@example.com:443?security=tls#Synthetic");
     }
    }else throw Error(`unexpected ${url.href}`);
    const res=new EventEmitter();res.statusCode=200;res.headers={};
    res.resume=()=>{};callback(res);res.emit("data",answer);res.emit("end");
   });
  };return req;
 });
 const bundle=JSON.parse((await downloadVpnCatalog("kays-vpn")).toString());
 assert.equal(bundle.kind,"spdecode-kays-catalog-v1");
 assert.equal(bundle.catalog.plugs.length,1);
 assert.equal(bundle.catalog.requestable.length,1);
 assert(!("ads" in bundle.catalog));
 assert.deepEqual(bundle.catalog.profile,{allowed:true});
 assert.match(bundle.payloads[PLUG],/^vless:\/\//);
 assert.match(bundle.payloads[SERVER],/^vless:\/\//);
 assert.deepEqual(bundle.missing,{});
 assert.equal(bundle.bootKeys.length,1);
 assert.equal(plugAttempts,2);
 assert.equal(calls.filter(x=>x.url.endsWith("kv_app_payload2")).length,3);
 assert(calls.every(x=>x.options.lookup));
 const packed=JSON.stringify(bundle);
 for(const secret of [ENV.SPDECODE_KAYS_API_KEY,ENV.SPDECODE_KAYS_APP_KEY,
   ENV.SPDECODE_KAYS_PAYLOAD_SECRET,ENV.SPDECODE_KAYS_DEVICE_ID])
  assert(!packed.includes(secret));
});
