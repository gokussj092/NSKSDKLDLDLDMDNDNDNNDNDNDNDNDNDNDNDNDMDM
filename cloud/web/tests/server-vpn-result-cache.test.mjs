import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,readFile,writeFile,rm,utimes,readdir,stat,chmod} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {sharedCatalog,renewDemandedCatalog,TTL_MS,REFRESH_AHEAD_MS,cacheable,retryDelaySeconds,RETRY_SCHEDULE_SECONDS} from "../lib/server-vpn-result-cache.mjs";

class RedisFixture {
 constructor(){this.data=new Map();this.active=0;}
 async get(k){const v=this.data.get(k);if(v&&v.until<=Date.now()){this.data.delete(k);return null;}return v?.value??null;}
 async set(k,value,{NX=false,PX,EX}={}){
  if(NX&&await this.get(k)!==null)return null;
  // No await between ownership test and assignment in this fixture.
  if(NX&&this.data.has(k))return null;
  this.data.set(k,{value,until:Date.now()+(PX??(EX??86400)*1000)});return "OK";
 }
 async eval(script,{keys,arguments:args}){if(await this.get(keys[0])!==args[0])return 0;this.data.delete(keys[0]);return 1;}
 async incr(k){const n=(Number(await this.get(k))||0)+1;this.data.set(k,{value:String(n),until:Date.now()+86400000});return n;}
 async expire(k,seconds){const v=this.data.get(k);if(v)v.until=Date.now()+seconds*1000;return v?1:0;}
 async del(k){return this.data.delete(k)?1:0;}
 ttl(k){const v=this.data.get(k);return v?Math.round((v.until-Date.now())/1000):-2;}
 async zCard(){return this.active;}
 async zRemRangeByScore(){return 0;}
}
const result=(text,extra={})=>Response.json({status:"success",rawText:text,isPartial:false,requestId:"original-private-id",...extra});
async function fixture(t,extra={}){
 const root=await mkdtemp(join(tmpdir(),"catalog-cache-"));t.after(()=>rm(root,{recursive:true,force:true}));
 const r=new RedisFixture(),clock={value:Date.now()},calls={value:0};
 const cfg={id:"sample-vpn",revision:"test-v1",root,enabled:true,
  now:()=>clock.value,sleep:()=>new Promise(r=>setTimeout(r,15)),waitMs:5000,
  load:async()=>result("fixture-"+(++calls.value)),...extra};
 return {r,cfg,clock,calls,path:join(root,"catalog-sample-vpn.json")};
}
test("shared result: worker called once; private plain JSON; new requestId and no-store",async t=>{
 const {r,cfg,calls,path}=await fixture(t);
 const x=await (await sharedCatalog(r,cfg)).json();
 const second=await sharedCatalog(r,cfg),y=await second.json();
 const third=await (await sharedCatalog(r,cfg)).json();
 assert.equal(calls.value,1);assert.equal(x.rawText,y.rawText);assert.equal(third.rawText,y.rawText);
 assert.notEqual(y.requestId,x.requestId);assert.notEqual(y.requestId,third.requestId);
 assert.match(second.headers.get("cache-control"),/no-store/);
 const disk=await readFile(path,"utf8");const entry=JSON.parse(disk);
 assert.equal(entry.result.rawText,"fixture-1");assert.equal(entry.id,cfg.id);
 assert.equal(entry.revision,cfg.revision);assert.equal(entry.schema,2);
 assert.equal((await stat(path)).mode&0o777,0o600);
 assert.equal(disk.includes("original-private-id"),false);
});
test("concurrent misses use just one load",async t=>{
 const {r,cfg,calls}=await fixture(t);
 cfg.load=async()=>{calls.value++;await new Promise(r=>setTimeout(r,50));return result("one-result");};
 const all=await Promise.all(Array.from({length:12},()=>sharedCatalog(r,cfg)));
 assert.equal(calls.value,1);
 assert.deepEqual(await Promise.all(all.map(async r=>(await r.json()).rawText)),Array(12).fill("one-result"));
});
test("refresh ahead uses active demand; serves fresh copy while renewal runs",async t=>{
 const {r,cfg,clock,calls,path}=await fixture(t);
 await sharedCatalog(r,cfg);
 clock.value+=TTL_MS-REFRESH_AHEAD_MS+1000;
 const oldMtime=new Date(Date.now()-(TTL_MS-REFRESH_AHEAD_MS+1000));await utimes(path,oldMtime,oldMtime);
 r.active=1;assert.equal(await renewDemandedCatalog(r,[cfg]),false);r.active=0;
 let unblock;const completion=new Promise(resolve=>{unblock=resolve;});
 let entered;const loading=new Promise(resolve=>{entered=resolve;});
 const renewal=renewDemandedCatalog(r,[{...cfg,load:async()=>{calls.value++;entered();await completion;return result("renewed");}}]);
 await loading;assert.equal((await (await sharedCatalog(r,cfg)).json()).rawText,"fixture-1");
 unblock();assert.equal(await renewal,true);
 assert.equal((await (await sharedCatalog(r,cfg)).json()).rawText,"renewed");
 assert.equal(calls.value,2);
 assert.equal(await renewDemandedCatalog(r,[cfg]),false);
});
test("failed refresh keeps still-valid result; expiration fails closed",async t=>{
 const {r,cfg,clock,path}=await fixture(t);
 await sharedCatalog(r,cfg);
 clock.value+=TTL_MS-REFRESH_AHEAD_MS+1000;
 const oldMtime=new Date(Date.now()-TTL_MS+REFRESH_AHEAD_MS-1000);await utimes(path,oldMtime,oldMtime);
 assert.equal(await renewDemandedCatalog(r,[{...cfg,load:async()=>Response.json({error:{code:"REMOTE_PROVIDER_UNAVAILABLE"}},{status:502})}]),true);
 assert.equal((await (await sharedCatalog(r,cfg)).json()).rawText,"fixture-1");
 clock.value+=REFRESH_AHEAD_MS;
 await assert.rejects(()=>sharedCatalog(r,cfg),/SERVICE_UNAVAILABLE/);
});
test("cache misses after revision change, malformed JSON, wrong provider or loose permissions",async t=>{
 const {r,cfg,calls,path}=await fixture(t);
 await sharedCatalog(r,cfg);
 const newCfg={...cfg,revision:"test-v2"};
 assert.equal((await (await sharedCatalog(r,newCfg)).json()).rawText,"fixture-2");
 await writeFile(path,"{incomplete");
 assert.equal((await (await sharedCatalog(r,newCfg)).json()).rawText,"fixture-3");
 const wrong=JSON.parse(await readFile(path,"utf8"));wrong.id="other-vpn";
 await writeFile(path,JSON.stringify(wrong));
 assert.equal((await (await sharedCatalog(r,newCfg)).json()).rawText,"fixture-4");
 await chmod(path,0o644);
 assert.equal((await (await sharedCatalog(r,newCfg)).json()).rawText,"fixture-5");
 assert.equal(calls.value,5);assert.equal((await stat(path)).mode&0o777,0o600);
});
test("legacy binary entries are discarded without conversion",async t=>{
 const {r,cfg,calls,path}=await fixture(t);
 await writeFile(join(cfg.root,"catalog-sample-vpn.bin"),"legacy",{mode:0o600});
 assert.equal((await (await sharedCatalog(r,cfg)).json()).rawText,"fixture-1");
 assert.deepEqual(await readdir(cfg.root),["catalog-sample-vpn.json"]);
 assert.equal(JSON.parse(await readFile(path,"utf8")).result.rawText,"fixture-1");
 await sharedCatalog(r,cfg);assert.equal(calls.value,1);
});
test("expired result cannot be served; eligible provider is downloaded again",async t=>{
 const {r,cfg,clock,calls}=await fixture(t);
 await sharedCatalog(r,cfg);clock.value+=TTL_MS;
 assert.equal((await (await sharedCatalog(r,cfg)).json()).rawText,"fixture-2");assert.equal(calls.value,2);
});
test("invalid partial, failure, disabled and excluded providers cannot publish",async t=>{
 const {r,cfg,calls}=await fixture(t);
 assert.equal(cacheable("opentunnel-ssh"),false);
 assert.equal(cacheable("speigo-vpn-ssh"),false);
 assert.equal(cacheable("mkk-hyper"),true);
 assert.equal(cacheable("../escape"),false);
 const partial=await sharedCatalog(r,{...cfg,load:async()=>result("partial",{isPartial:true})});
 assert.equal((await partial.json()).isPartial,true);
 assert.deepEqual(await readdir(cfg.root),[]);
 await sharedCatalog(r,{...cfg,id:"disabled",enabled:false});
 await sharedCatalog(r,{...cfg,id:"opentunnel-ssh"});
 assert.deepEqual(await readdir(cfg.root),[]);
 assert.equal(calls.value,2);
});
test("maintenance or provider revocation prevents use and publication",async t=>{
 const {r,cfg}=await fixture(t);await sharedCatalog(r,cfg);
 await assert.rejects(()=>sharedCatalog(r,{...cfg,isCurrent:async()=>false}),/SERVICE_UNAVAILABLE/);
 assert.equal(await renewDemandedCatalog(r,[{...cfg,isCurrent:async()=>false}]),false);
});
test("scheduler never warms catalog without user demand",async t=>{
 const {r,cfg,calls}=await fixture(t);assert.equal(await renewDemandedCatalog(r,[cfg]),false);assert.equal(calls.value,0);
});

function mkkResult(partial,tag="mkk",padding=""){
 const sources=["servers","static","subscriptions","legacy-subscriptions"].map((name,i)=>
   partial&&i>0?{name,status:"error",error:"REMOTE_PROVIDER_UNAVAILABLE"}:
   {name,status:"ok",records:1,data:[{tag,padding:i===0?padding:""}]});
 const doc={provider:"mkk-hyper",complete:!partial,sourceCount:4,successfulSources:partial?1:4,sources};
 return result(JSON.stringify(doc),{kind:"vpn_catalog",providerId:"mkk-hyper",
   structuredJson:doc,isPartial:partial,warnings:partial?["PARTIAL_SOURCE_FAILURE"]:[]});
}
test("MKK validated partial is shared, preserving warnings, then upgrades to complete",async t=>{
 const {r,cfg,clock,calls}=await fixture(t,{id:"mkk-hyper"});
 const path=join(cfg.root,"catalog-mkk-hyper.json");
 cfg.load=async()=>{calls.value++;return mkkResult(true);};
 await sharedCatalog(r,cfg);
 const hit=await (await sharedCatalog(r,cfg)).json();
 assert.equal(calls.value,1);assert.equal(hit.isPartial,true);
 assert.deepEqual(hit.warnings,["PARTIAL_SOURCE_FAILURE"]);
 assert.equal(hit.structuredJson.successfulSources,1);
 clock.value+=TTL_MS-REFRESH_AHEAD_MS+1000;
 const old=new Date(Date.now()-TTL_MS+REFRESH_AHEAD_MS-1000);await utimes(path,old,old);
 assert.equal(await renewDemandedCatalog(r,[{...cfg,load:async()=>mkkResult(false)}]),true);
 assert.equal((await (await sharedCatalog(r,cfg)).json()).isPartial,false);
});
test("MKK fresh complete result is not degraded by partial renewal",async t=>{
 const {r,cfg,clock}=await fixture(t,{id:"mkk-hyper",load:async()=>mkkResult(false,"complete")});
 const path=join(cfg.root,"catalog-mkk-hyper.json");await sharedCatalog(r,cfg);
 clock.value+=TTL_MS-REFRESH_AHEAD_MS+1000;
 const old=new Date(Date.now()-TTL_MS+REFRESH_AHEAD_MS-1000);await utimes(path,old,old);
 await renewDemandedCatalog(r,[{...cfg,load:async()=>mkkResult(true)}]);
 const hit=await (await sharedCatalog(r,cfg)).json();assert.equal(hit.isPartial,false);
 assert.equal(hit.structuredJson.sources[0].data[0].tag,"complete");
});
test("MKK result above ordinary 6 MiB cap can be cached",async t=>{
 const {r,cfg,calls}=await fixture(t,{id:"mkk-hyper"});
 cfg.load=async()=>{calls.value++;return mkkResult(false,"large","x".repeat(4*1024*1024));};
 await sharedCatalog(r,cfg);
 const hit=await (await sharedCatalog(r,cfg)).json();
 assert.equal(calls.value,1);assert.equal(hit.isPartial,false);
 assert.equal(hit.structuredJson.sources[0].data[0].padding.length,4*1024*1024);
});
test("MKK missing partial warnings must not be cached",async t=>{
 const {r,cfg}=await fixture(t,{id:"mkk-hyper"});
 cfg.load=async()=>{const data=await mkkResult(true).json();data.warnings=[];return Response.json(data);};
 await sharedCatalog(r,cfg);assert.deepEqual(await readdir(cfg.root),[]);
});

function partialResult(id,tag="partial"){
 const doc={Version:"1",Servers:[{Name:tag}],
  decryptionStatus:{complete:false,unresolvedFields:2,
   locations:["Servers[0].Payload"]}};
 return result(JSON.stringify(doc),{kind:"vpn_catalog",providerId:id,
   structuredJson:doc,isPartial:true,warnings:["ENCRYPTED_FIELDS_PENDING"]});
}
function completeResult(id,tag="complete"){
 const doc={Version:"1",Servers:[{Name:tag}]};
 return result(JSON.stringify(doc),{kind:"vpn_catalog",providerId:id,
   structuredJson:doc,isPartial:false,warnings:[]});
}
test("accepted honest partial live catalog is cached, no backoff, then upgrades",async t=>{
 const {r,cfg,clock,calls}=await fixture(t,{id:"bee-vpn"});
 const path=join(cfg.root,"catalog-bee-vpn.json");
 cfg.load=async()=>{calls.value++;return partialResult("bee-vpn");};
 const first=await (await sharedCatalog(r,cfg)).json();
 assert.equal(first.isPartial,true);
 const hit=await (await sharedCatalog(r,cfg)).json();
 assert.equal(calls.value,1);assert.equal(hit.isPartial,true);
 assert.deepEqual(hit.warnings,["ENCRYPTED_FIELDS_PENDING"]);
 // No retry backoff was armed by the accepted partial.
 assert.equal(await r.get("spc8:catalog-cache:v1:retry:bee-vpn"),null);
 // Renewal upgrades the partial snapshot to complete.
 clock.value+=TTL_MS-REFRESH_AHEAD_MS+1000;
 const old=new Date(Date.now()-TTL_MS+REFRESH_AHEAD_MS-1000);await utimes(path,old,old);
 assert.equal(await renewDemandedCatalog(r,[{...cfg,load:async()=>completeResult("bee-vpn")}]),true);
 assert.equal((await (await sharedCatalog(r,cfg)).json()).isPartial,false);
});
test("fresh complete snapshot is not degraded by partial renewal",async t=>{
 const {r,cfg,clock}=await fixture(t,{id:"bee-vpn",
  load:async()=>completeResult("bee-vpn")});
 const path=join(cfg.root,"catalog-bee-vpn.json");await sharedCatalog(r,cfg);
 clock.value+=TTL_MS-REFRESH_AHEAD_MS+1000;
 const old=new Date(Date.now()-TTL_MS+REFRESH_AHEAD_MS-1000);await utimes(path,old,old);
 await renewDemandedCatalog(r,[{...cfg,load:async()=>partialResult("bee-vpn")}]);
 const hit=await (await sharedCatalog(r,cfg)).json();
 assert.equal(hit.isPartial,false);
 assert.equal(hit.structuredJson.Servers[0].Name,"complete");
});
test("cached partial is revalidated on read; corrupt partial is not served",async t=>{
 const {r,cfg,calls}=await fixture(t,{id:"bee-vpn"});
 const path=join(cfg.root,"catalog-bee-vpn.json");
 cfg.load=async()=>{calls.value++;return partialResult("bee-vpn","v"+calls.value);};
 await sharedCatalog(r,cfg);
 const entry=JSON.parse(await readFile(path,"utf8"));
 entry.result.warnings=[]; // strip the partial warning on disk
 await writeFile(path,JSON.stringify(entry),{mode:0o600});
 const again=await (await sharedCatalog(r,cfg)).json();
 assert.equal(calls.value,2);
 assert.equal(again.structuredJson.Servers[0].Name,"v2");
 assert.deepEqual(again.warnings,["ENCRYPTED_FIELDS_PENDING"]);
});
test("complete claim with sealed-field evidence is never cached",async t=>{
 const {r,cfg}=await fixture(t,{id:"bee-vpn"});
 cfg.load=async()=>{const data=await partialResult("bee-vpn").json();
  data.isPartial=false;data.warnings=[];return Response.json(data);};
 await sharedCatalog(r,cfg);assert.deepEqual(await readdir(cfg.root),[]);
});

test("dead-provider backoff escalates 5/15/30/60/120m with jitter and resets on success",async t=>{
 assert.deepEqual([...RETRY_SCHEDULE_SECONDS],[300,900,1800,3600,7200]);
 assert.equal(retryDelaySeconds(1,()=>0.5),300);
 assert.equal(retryDelaySeconds(2,()=>0.5),900);
 assert.equal(retryDelaySeconds(99,()=>0.5),7200);
 assert.ok(retryDelaySeconds(3,()=>0)>=1440&&retryDelaySeconds(3,()=>1)<=2160);
 const {r,cfg}=await fixture(t);
 const fail={...cfg,random:()=>0.5,
  load:async()=>Response.json({error:{code:"REMOTE_PROVIDER_UNAVAILABLE"}},{status:502})};
 const retry="spc8:catalog-cache:v1:retry:sample-vpn";
 const streak="spc8:catalog-cache:v1:retry-streak:sample-vpn";
 await sharedCatalog(r,fail);
 assert.equal(await r.get(retry),"1");assert.ok(Math.abs(r.ttl(retry)-300)<=2);
 // Simulate the backoff window expiring; the streak must survive it.
 await r.del(retry);
 await sharedCatalog(r,fail);
 assert.equal(await r.get(retry),"2");assert.ok(Math.abs(r.ttl(retry)-900)<=2);
 await r.del(retry);
 await sharedCatalog(r,{...cfg,random:()=>0.5});
 assert.equal(await r.get(streak),null);assert.equal(await r.get(retry),null);
});
