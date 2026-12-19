import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import {EventEmitter} from "node:events";
import {createECDH,createCipheriv,createHmac,randomBytes,randomUUID} from "node:crypto";
import {readFileSync} from "node:fs";
import {downloadVpnCatalog} from "../lib/server-vpn-provider.mjs";
import {decodeServerVpn} from "../lib/server-vpn-gateway.mjs";
import {fetchWorker} from "../lib/c3-gateway.mjs";
const fixture=JSON.parse(readFileSync(new URL("../../../tests/golden/gtk_vpn_catalog_vectors.json",import.meta.url),"utf8"));
const endpoints={
 servers:["/api/servers",""],
};
const report=fixture.expected;
const workerResult=()=>({apiVersion:"v1",status:"success",kind:"vpn_catalog",providerId:"gtk-vpn",
 structuredJson:report,rawText:JSON.stringify(report),isPartial:false,warnings:[],exporterCertified:false});
// CAT 151: the broker performs the app GTKX handshake; the mock server
// seals the fixture catalog exactly like gtkpro.xyz:9443 does.
function gtkxSeal(clientPubB64,clientNonceB64,plain){
 const clientPub=Buffer.from(clientPubB64,"base64url");
 const clientNonce=Buffer.from(clientNonceB64,"base64url");
 const ecdh=createECDH("prime256v1");ecdh.generateKeys();
 const serverPub=ecdh.getPublicKey(null,"uncompressed");
 const secret=ecdh.computeSecret(clientPub);
 const prk=createHmac("sha256",clientNonce).update(secret).digest();
 const key=createHmac("sha256",prk)
  .update(Buffer.concat([Buffer.from("GTK/servers/v2"),clientPub,serverPub,Buffer.from([1])])).digest();
 const gcmNonce=randomBytes(12);
 const cipher=createCipheriv("aes-256-gcm",key,gcmNonce);
 cipher.setAAD(Buffer.concat([Buffer.from("GTKX"),Buffer.from([2]),serverPub,clientNonce]));
 const body=Buffer.concat([cipher.update(plain),cipher.final(),cipher.getAuthTag()]);
 const head=Buffer.alloc(87);head.write("GTKX",0);head[4]=2;head[5]=65;
 serverPub.copy(head,6);gcmNonce.copy(head,71);head.writeUInt32BE(body.length,83);
 return Buffer.concat([head,body]);
}
function environment(t){
 const env={CLOUD_API_ENABLED:"true",CLOUD_SERVER_VPN_ENABLED:"true",CLOUD_BETA_ADMISSION_ENABLED:"true",
  CLOUD_WORKER_TOKEN:"w".repeat(48),CLOUD_SESSION_SIGNING_KEY:"s".repeat(48),
  CLOUD_GOOGLE_PLAY_PACKAGE:"com.ghostdeveloper.spdecode",CLOUD_REDIS_URL:"redis://redis:6379",
  CLOUD_TRUST_PROXY:"true",WORKER_INTERNAL_URL:"http://decoder-worker:8787"};
 for(const [key,value] of Object.entries(env)){
  const prior=process.env[key];process.env[key]=value;
  t.after(()=>{if(prior===undefined)delete process.env[key];else process.env[key]=prior;});
 }return env;
}
function transport(t,{failUsers=false,redirect=null,address="93.184.216.34"}={}){
 const seen=[];
 t.mock.method(dns,"lookup",async host=>{assert.equal(host,"gtkpro.xyz");return [{address,family:4}];});
 t.mock.method(https,"request",(url,options,callback)=>{
  const source=Object.keys(endpoints).find(name=>url.pathname===endpoints[name][0]);
  assert(source);seen.push(source);
  assert.equal(url.hostname,"gtkpro.xyz");assert.equal(url.port,"9443");
  assert.equal(url.search,endpoints[source][1]);
  assert.equal(options.headers["X-App-Version"],"1.0.1750");
  assert.equal(options.headers["X-Lazy-Creds"],"1");
  assert.ok(options.headers["X-Kx-Pub"]);assert.ok(options.headers["X-Kx-Nonce"]);
  assert.equal(options.rejectUnauthorized,true);assert.equal(options.minVersion,"TLSv1.2");
  options.lookup(url.hostname,{},(err,ip,family)=>{assert.equal(err,null);assert.equal(ip,address);assert.equal(family,4);});
  const request=new EventEmitter();request.destroy=()=>{};
  request.end=()=>queueMicrotask(()=>{
   const response=new EventEmitter();response.resume=()=>{};
   response.statusCode=redirect?302:failUsers?503:200;
   response.headers=redirect?{location:redirect}:{};callback(response);
   if(response.statusCode===200){response.emit("data",gtkxSeal(options.headers["X-Kx-Pub"],options.headers["X-Kx-Nonce"],Buffer.from(fixture.catalog)));response.emit("end");}
  });return request;
 });return seen;
}
class Redis {
 constructor(jti){this.values=new Map([["spc3:session:"+jti,"1"]]);}
 async get(key){return this.values.get(key)??null;}
 async incr(key){const next=Number(this.values.get(key)||0)+1;this.values.set(key,String(next));return next;}
 async expire(){return 1;} async eval(script,opts){if(script.includes("spdecode:throttle:v1"))return this.incr(opts.keys[0]);return 1;} async zRem(){return 1;}
}
function authenticatedRequest(env){
 const now=Math.floor(Date.now()/1000),jti=randomUUID();
 const body=Buffer.from(JSON.stringify({iss:"spdecode-cloud",aud:"spdecode-android-v1",scope:"decode",iat:now,exp:now+300,jti})).toString("base64url");
 const token=body+"."+createHmac("sha256",env.CLOUD_SESSION_SIGNING_KEY).update(body).digest("base64url");
 return {redis:new Redis(jti),request:new Request("https://api.example.test/api/v1/server-vpn/decode",{
  method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+token},body:JSON.stringify({id:"gtk-vpn",consent:true}),
 })};
}
test("fixed source uses vetted DNS, TLS and the exact approved path without redirects",async t=>{
 environment(t);const seen=transport(t);
 for(const source of Object.keys(endpoints))assert.equal((await downloadVpnCatalog("gtk-vpn",source)).toString(),fixture.catalog);
 assert.deepEqual(seen,["servers"]);
 await assert.rejects(()=>downloadVpnCatalog("gtk-vpn","https://evil.invalid"),{code:"UNSUPPORTED_FORMAT"});
});
test("GTK VPN refuses even same-origin redirects from its validated direct source",async t=>{
 environment(t);transport(t,{redirect:"https://gtkpro.xyz/other"});
 await assert.rejects(()=>downloadVpnCatalog("gtk-vpn","servers"),{code:"REMOTE_NETWORK_DENIED"});
});
test("GTK VPN refuses private DNS before opening any HTTPS socket",async t=>{
 environment(t);const seen=transport(t,{address:"127.0.0.1"});
 await assert.rejects(()=>downloadVpnCatalog("gtk-vpn","servers"),{code:"REMOTE_NETWORK_DENIED"});assert.deepEqual(seen,[]);
});
test("authenticated broker sends the entire single-source catalog to the worker",async t=>{
 const env=environment(t),seen=transport(t),{request,redis}=authenticatedRequest(env);let workerCalls=0;
 const response=await decodeServerVpn(request,{storeProvider:async()=>redis,fetchImpl:async(url,options)=>{
  workerCalls++;assert.equal(url,"http://decoder-worker:8787/internal/v1/decode/import/server-vpn");
  const input=JSON.parse(options.body);assert.equal(input.providerId,"gtk-vpn");
  assert.equal(Buffer.from(input.dataBase64,"base64").toString(),fixture.catalog);
  return Response.json(workerResult());
 }});
 assert.equal(response.status,200);assert.equal(workerCalls,1);assert.deepEqual(seen,["servers"]);
 const result=await response.json();assert.equal(result.isPartial,false);assert.deepEqual(result.structuredJson,report);
});
test("unavailable source cannot be reported as a successful catalog",async t=>{
 const env=environment(t);transport(t,{failUsers:true});const {request,redis}=authenticatedRequest(env);let workerCalled=false;
 const response=await decodeServerVpn(request,{storeProvider:async()=>redis,fetchImpl:async()=>{workerCalled=true;throw Error("unexpected");}});
 assert.equal(response.status,502);assert.equal(workerCalled,false);assert.equal((await response.json()).error.code,"REMOTE_PROVIDER_UNAVAILABLE");
});
test("worker result must match the complete server document",async t=>{
 environment(t);
 for(const bad of [
  {...workerResult(),kind:"file"},
  {...workerResult(),rawText:JSON.stringify({...report,servers:[]})},
  {...workerResult(),rawText:JSON.stringify({...report,count:99})},
  {...workerResult(),providerId:"other"},{...workerResult(),isPartial:true},
 ])await assert.rejects(()=>fetchWorker("server-vpn",{providerId:"gtk-vpn"},{workerToken:"w".repeat(48)},
  {fetchImpl:async()=>Response.json(bad)}),/INVALID_WORKER_RESULT/);
});
