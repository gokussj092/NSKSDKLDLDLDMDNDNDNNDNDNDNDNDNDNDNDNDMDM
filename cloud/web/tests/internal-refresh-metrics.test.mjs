import test from "node:test";
import assert from "node:assert/strict";
import {recordWorkerResult,usageReport} from "../lib/c6-ops-store.mjs";
import {recordProblemOutcome,readProblemObservability} from "../lib/c16-problem-observability.mjs";
import {limits} from "../lib/c3-config.mjs";

class FakeRedis{
 constructor(){this.strings=new Map();this.hashes=new Map();this.lists=new Map();}
 async get(k){return this.strings.get(k)??null;}
 async set(k,v,{NX}={}){if(NX&&this.strings.has(k))return null;this.strings.set(k,v);return "OK";}
 async incr(k){const n=(Number(this.strings.get(k))||0)+1;this.strings.set(k,String(n));return n;}
 async expire(){return 1;}
 async mGet(keys){return keys.map(k=>this.strings.get(k)??null);}
 async hGetAll(k){return {...(this.hashes.get(k)||{})};}
 async hGet(k,f){return (this.hashes.get(k)||{})[f]??null;}
 async hLen(k){return Object.keys(this.hashes.get(k)||{}).length;}
 async hSet(k,f,v){const h=this.hashes.get(k)||{};h[f]=v;this.hashes.set(k,h);return 1;}
 async hIncrBy(k,f,n){const h=this.hashes.get(k)||{};h[f]=(Number(h[f])||0)+n;this.hashes.set(k,h);return h[f];}
 async lPush(k,v){this.lists.set(k,[v,...(this.lists.get(k)||[])]);return 1;}
 async lTrim(k,a,b){this.lists.set(k,(this.lists.get(k)||[]).slice(a,b+1));}
 async lRange(k,a,b){return (this.lists.get(k)||[]).slice(a,b+1);}
 multi(){const cmds=[],tx={};
  for(const m of ["hIncrBy","hSet","expire","incr","lPush","lTrim"])
   tx[m]=(...args)=>{cmds.push([m,...args]);return tx;};
  tx.exec=async()=>{for(const [m,...args] of cmds)await this[m](...args);return [];};
  return tx;}
}

test("internal refresh never enters user totals; provider stays visible separately",async()=>{
 const redis=new FakeRedis();
 for(let i=0;i<9;i++)
  await recordWorkerResult(redis,"failed",{kind:"server-vpn",format:"creeb",
   source:"internal-refresh",errorCode:"REMOTE_PROVIDER_UNAVAILABLE",latencyMs:100,
   route:"live",app:"creeb",origin:"creeb"});
 await recordWorkerResult(redis,"success",{kind:"file",format:"hc",bytes:10});
 const report=await usageReport(redis,1);
 assert.equal(report.successfulDecodes,1);
 assert.equal(report.failedDecodes,0);
 assert.equal(report.totalDecodes,1);
 assert.equal(report.internalRefresh.attempts,9);
 assert.equal(report.internalRefresh.failed,9);
 assert.deepEqual(report.internalRefresh.providers,
  [{extension:"vpn-creeb",attempts:9,success:0,failed:9,warnings:0}]);
 assert.equal(report.extensions.some(x=>x.extension==="vpn-creeb"),false);
});

test("c16 user rates exclude internal refresh, live origin health keeps it",async()=>{
 const redis=new FakeRedis();
 const now=Date.now();
 await recordProblemOutcome(redis,{kind:"server-vpn",format:"creeb",app:"creeb",
  origin:"creeb",route:"live",outcome:"failed",source:"internal-refresh",
  errorCode:"REMOTE_PROVIDER_UNAVAILABLE",latencyMs:50},{now});
 const obs=await readProblemObservability(redis,1,{now});
 assert.equal(obs.period.overall.attempts,0);
 assert.equal(obs.live.find(x=>x.origin==="creeb")?.failed,1);
});

test("relaxed anti-abuse ceilings stay finite",()=>{
 assert.equal(limits.requestsPerSessionMinute,90);
 assert.equal(limits.maxActivePerSession,4);
 assert.equal(limits.requestsPerIpWindow,360);
});

import {recordOpsTelemetry,readOpsReport} from "../lib/c14-ops-observability.mjs";
test("c14 sources split user vs internal-refresh",async()=>{
 const redis=new FakeRedis();
 await recordOpsTelemetry(redis,{format:"vpn-creeb",service:"serverVpn",
  outcome:"failed",errorCode:"REMOTE_PROVIDER_UNAVAILABLE",latencyMs:10,
  source:"internal-refresh"});
 await recordOpsTelemetry(redis,{format:"hc",service:"files",
  outcome:"success",latencyMs:10});
 const report=await readOpsReport(redis,1);
 assert.deepEqual(report.sources["internal-refresh"],
  {events:1,success:0,failed:1,warnings:0});
 assert.deepEqual(report.sources.user,{events:1,success:1,failed:0,warnings:0});
});
