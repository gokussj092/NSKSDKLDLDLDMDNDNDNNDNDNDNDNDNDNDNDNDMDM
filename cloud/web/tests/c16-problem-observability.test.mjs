import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {recordProblemOutcome,readProblemObservability,setProblemState,
 linkSupportThread,unlinkSupportThread,markDeployment,tijuanaAlertWindow,
 safePartialSummary,sanitizeSealedFields,causeForCode,problemIdFor}
 from "../lib/c16-problem-observability.mjs";
const read=path=>readFileSync(new URL("../"+path,import.meta.url),"utf8");
class FakeRedis{
 constructor(){this.hashes=new Map();this.lists=new Map();}
 async hGetAll(k){return {...(this.hashes.get(k)||{})};}
 async hGet(k,f){return (this.hashes.get(k)||{})[f]??null;}
 async hLen(k){return Object.keys(this.hashes.get(k)||{}).length;}
 async hSet(k,f,v){const h=this.hashes.get(k)||{};h[f]=v;this.hashes.set(k,h);return 1;}
 async hIncrBy(k,f,n){const h=this.hashes.get(k)||{};h[f]=(Number(h[f])||0)+n;
  this.hashes.set(k,h);return h[f];}
 async hDel(k,f){const h=this.hashes.get(k)||{};delete h[f];return 1;}
 async lPush(k,v){this.lists.set(k,[v,...(this.lists.get(k)||[])]);return 1;}
 async lTrim(k,a,b){this.lists.set(k,(this.lists.get(k)||[]).slice(a,b+1));}
 async lRange(k,a,b){return (this.lists.get(k)||[]).slice(a,b+1);}
 async expire(){return 1;}
 multi(){const cmds=[],tx={};
  for(const m of ["hIncrBy","hSet","expire","lPush","lTrim"])
   tx[m]=(...args)=>{cmds.push([m,...args]);return tx;};
  tx.exec=async()=>{for(const [m,...args] of cmds)await this[m](...args);return [];};
  return tx;}
}
const T0=Date.parse("2026-12-21T18:00:00.000Z"); // 10:00 Tijuana (UTC-8)

test("cause grouping keeps app/route/variant/version/date detail, no PII",async()=>{
 const redis=new FakeRedis();
 const meta={kind:"file",format:"hc",app:"hc",variant:"v9",outcome:"failed",
  errorCode:"DECODE_FAILED",bytes:2048,appVersion:"1.1.50",
  filename:"private.hc",password:"secret",url:"https://example.invalid/x"};
 const id=await recordProblemOutcome(redis,meta,{now:T0});
 assert.equal(id,problemIdFor({cause:"engine",app:"hc",route:"file",
  variant:"v9",code:"DECODE_FAILED"}));
 await recordProblemOutcome(redis,{...meta,appVersion:"1.1.49"},{now:T0+1000});
 await recordProblemOutcome(redis,{kind:"text",outcome:"failed",
  errorCode:"ENGINE_TIMEOUT",appVersion:"1.1.50"},{now:T0+2000});
 const obs=await readProblemObservability(redis,7,{now:T0+3000});
 assert.equal(obs.byCause[0].cause,"engine");
 assert.equal(obs.byCause[0].periodCount,2);
 const problem=obs.problems.find(p=>p.id===id);
 assert.equal(problem.state,"new");assert.equal(problem.count,2);
 assert.equal(problem.route,"file");assert.equal(problem.variant,"v9");
 assert.deepEqual(problem.versions.map(v=>v.version).sort(),
  ["1.1.49","1.1.50"]);
 assert.ok(problem.firstSeen&&problem.lastSeen>=problem.firstSeen);
 assert.equal(obs.top10[0].id,id);
 assert.ok(obs.top10[0].share>0);
 const hcSample=obs.samples.find(x=>x.format==="hc");
 assert.equal(hcSample.sizeBucket,"≤64 KiB");
 const stored=JSON.stringify([[...redis.hashes],[...redis.lists]]);
 for(const secret of ["private.hc","secret","example.invalid"])
  assert.ok(!stored.includes(secret),secret);
 assert.equal(causeForCode("REMOTE_PROVIDER_UNAVAILABLE"),"provider-network");
 assert.equal(causeForCode("ENCRYPTED_FIELDS_PENDING"),"sealed-fields");
});

test("state flow new/reviewing/fixed/verified and auto-regression + alert",async()=>{
 const redis=new FakeRedis();
 const meta={kind:"server-vpn",format:"mkk-hyper",app:"mkk-hyper",
  route:"live",origin:"mkk-hyper",outcome:"failed",
  errorCode:"REMOTE_PROVIDER_UNAVAILABLE",latencyMs:1200,appVersion:"1.1.50"};
 const id=await recordProblemOutcome(redis,meta,{now:T0});
 let obs=await readProblemObservability(redis,7,{now:T0});
 assert.equal(obs.alerts.length,1);assert.equal(obs.alerts[0].type,"new");
 assert.equal(obs.alerts[0].status,"ready"); // inside Tijuana window
 await setProblemState(redis,{problemId:id,state:"reviewing"},{now:T0+1000});
 await setProblemState(redis,{problemId:id,state:"fixed",
  commit:"0a5ef600",note:"provider retry"},{now:T0+2000});
 await setProblemState(redis,{problemId:id,state:"verified"},{now:T0+3000});
 // New occurrence after verified => regressed + queued alert.
 await recordProblemOutcome(redis,meta,{now:T0+4000});
 obs=await readProblemObservability(redis,7,{now:T0+5000});
 const problem=obs.problems.find(p=>p.id===id);
 assert.equal(problem.state,"regressed");
 assert.equal(problem.commit,"0a5ef600");
 assert.ok(problem.history.some(h=>h.state==="regressed"));
 assert.ok(obs.alerts.some(a=>a.type==="regressed"));
 await assert.rejects(()=>setProblemState(redis,
  {problemId:id,state:"bogus"}),/INVALID_PROBLEM_STATE/);
 await assert.rejects(()=>setProblemState(redis,
  {problemId:"0".repeat(16),state:"fixed"}),/PROBLEM_NOT_FOUND/);
});

test("alerts queue outside 06:30-21:30 Tijuana, never sent",async()=>{
 // 2026-12-21T05:00Z = 2026-12-20 21:00 Tijuana (inside, until 21:30).
 assert.equal(tijuanaAlertWindow(Date.parse("2026-12-21T05:00:00Z")).inWindow,true);
 // 06:00Z = 22:00 Tijuana: queued until next 06:30 Tijuana = 14:30Z.
 const night=tijuanaAlertWindow(Date.parse("2026-12-21T06:00:00Z"));
 assert.equal(night.inWindow,false);
 assert.equal(night.deliverAfter,"2026-12-21T14:30:00.000Z");
 // 13:00Z = 05:00 Tijuana: queued until same-day 06:30 Tijuana = 14:30Z.
 const early=tijuanaAlertWindow(Date.parse("2026-12-21T13:00:00Z"));
 assert.equal(early.inWindow,false);
 assert.equal(early.deliverAfter,"2026-12-21T14:30:00.000Z");
 const redis=new FakeRedis();
 await recordProblemOutcome(redis,{kind:"file",format:"rt",app:"rt",
  outcome:"failed",errorCode:"DECODE_FAILED"},
  {now:Date.parse("2026-12-21T06:00:00Z")});
 const obs=await readProblemObservability(redis,7,
  {now:Date.parse("2026-12-21T06:00:00Z")});
 assert.equal(obs.alerts[0].status,"queued");
 assert.equal(obs.alertQueue.queued,1);
 assert.equal(obs.alertQueue.timezone,"America/Tijuana");
});

test("success rate by app/route and version; deployment before/after",async()=>{
 const redis=new FakeRedis();
 for(let i=0;i<8;i++)await recordProblemOutcome(redis,
  {kind:"file",format:"hc",app:"hc",outcome:"success",appVersion:"1.1.49"},
  {now:T0+i});
 for(let i=0;i<2;i++)await recordProblemOutcome(redis,
  {kind:"file",format:"hc",app:"hc",outcome:"failed",
   errorCode:"DECODE_FAILED",appVersion:"1.1.49"},{now:T0+100+i});
 const marker=await markDeployment(redis,
  {version:"1.1.50",commit:"0a5ef600b6cb"},{now:T0+1000});
 assert.equal(marker.version,"1.1.50");
 for(let i=0;i<9;i++)await recordProblemOutcome(redis,
  {kind:"file",format:"hc",app:"hc",outcome:"success",appVersion:"1.1.50"},
  {now:T0+2000+i});
 await recordProblemOutcome(redis,{kind:"file",format:"hc",app:"hc",
  outcome:"failed",errorCode:"DECODE_FAILED",appVersion:"1.1.50"},
  {now:T0+3000});
 const obs=await readProblemObservability(redis,7,{now:T0+4000});
 const hc=obs.period.byAppRoute.find(r=>r.app==="hc"&&r.route==="file");
 assert.equal(hc.attempts,20);assert.equal(hc.successRate,85);
 const v49=obs.period.byVersion.find(r=>r.version==="1.1.49");
 const v50=obs.period.byVersion.find(r=>r.version==="1.1.50");
 assert.equal(v49.successRate,80);assert.equal(v50.successRate,90);
 const deploy=obs.deployments[0];
 assert.equal(deploy.before.attempts,10);
 assert.equal(deploy.before.successRate,80);
 assert.equal(deploy.after.attempts,10);
 assert.equal(deploy.after.successRate,90);
 assert.equal(deploy.afterByVersion[0].version,"1.1.50");
});

test("partials: sealed fields ordered by usage, names only",async()=>{
 const summary=safePartialSummary({isPartial:true,
  warnings:["ENCRYPTED_FIELDS_PENDING"],
  structuredJson:{decryptionStatus:{complete:false,unresolvedFields:98,
   locations:["servers[0].password","servers[1].password","host",
    "bad field with spaces","https://example.invalid"]}}});
 assert.deepEqual(summary.sealedFields,["servers.password","host"]);
 assert.equal(summary.sealedCount,98);
 assert.deepEqual(sanitizeSealedFields(["a[12].b","a.b","x@y"]),["a.b"]);
 assert.equal(safePartialSummary({isPartial:false}),null);
 const redis=new FakeRedis();
 for(let i=0;i<3;i++)await recordProblemOutcome(redis,
  {kind:"server-vpn",format:"teamhz-plus",app:"teamhz-plus",route:"live",
   outcome:"warning",errorCode:"ENCRYPTED_FIELDS_PENDING",
   partial:{isPartial:true,sealedFields:["servers.password","host"],
    sealedCount:98},appVersion:"1.1.50"},{now:T0+i*61000});
 await recordProblemOutcome(redis,
  {kind:"server-vpn",format:"teamhz-plus",app:"teamhz-plus",route:"live",
   outcome:"warning",errorCode:"ENCRYPTED_FIELDS_PENDING",
   partial:{isPartial:true,sealedFields:["host"],sealedCount:2}},
  {now:T0+300000});
 const obs=await readProblemObservability(redis,7,{now:T0+400000});
 assert.equal(obs.partials.byAppRoute[0].partials,4);
 assert.equal(obs.partials.fields[0].field,"host");
 assert.equal(obs.partials.fields[0].count,4);
 assert.equal(obs.partials.fields[1].field,"servers.password");
 assert.equal(obs.period.byAppRoute[0].partial,4);
});

test("live origins: failure causes, latency, last success",async()=>{
 const redis=new FakeRedis();
 await recordProblemOutcome(redis,{kind:"server-vpn",format:"gtk-vpn",
  app:"gtk-vpn",route:"live",origin:"gtk-vpn",outcome:"success",
  latencyMs:500,appVersion:"1.1.50"},{now:T0});
 await recordProblemOutcome(redis,{kind:"server-vpn",format:"gtk-vpn",
  app:"gtk-vpn",route:"live",origin:"gtk-vpn",outcome:"failed",
  errorCode:"ENGINE_TIMEOUT",latencyMs:30000},{now:T0+60000});
 await recordProblemOutcome(redis,{kind:"server-vpn",format:"gtk-vpn",
  app:"gtk-vpn",route:"live",origin:"gtk-vpn",outcome:"failed",
  errorCode:"REMOTE_PROVIDER_UNAVAILABLE",latencyMs:1000},{now:T0+120000});
 const obs=await readProblemObservability(redis,7,{now:T0+180000});
 const live=obs.live.find(r=>r.origin==="gtk-vpn");
 assert.equal(live.success,1);assert.equal(live.failed,2);
 assert.equal(live.lastSuccessAt,new Date(T0).toISOString());
 assert.equal(live.minutesSinceSuccess,3);
 assert.equal(live.failuresSinceSuccess,2);
 assert.deepEqual(live.causes.map(c=>c.cause).sort(),
  ["provider-network","timeout"]);
 assert.ok(live.meanLatencyMs>0);
});

test("support link is internal and masked; unlink works",async()=>{
 const redis=new FakeRedis();
 const id=await recordProblemOutcome(redis,{kind:"file",format:"hc",
  app:"hc",outcome:"failed",errorCode:"DECODE_FAILED"},{now:T0});
 const threadId="123e4567-e89b-12d3-a456-426614174000";
 const link=await linkSupportThread(redis,{threadId,problemId:id},{now:T0});
 assert.equal(link.threadRef,"123e4567");
 let obs=await readProblemObservability(redis,7,{now:T0});
 assert.equal(obs.problems[0].supportLinks,1);
 assert.equal(obs.supportLinks[0].threadRef,"123e4567");
 assert.ok(!JSON.stringify(obs.supportLinks).includes(threadId));
 await unlinkSupportThread(redis,{threadId});
 obs=await readProblemObservability(redis,7,{now:T0});
 assert.equal(obs.problems[0].supportLinks,0);
 await assert.rejects(()=>linkSupportThread(redis,
  {threadId:"not-a-uuid",problemId:id}),/INVALID_SUPPORT_LINK/);
});

test("wiring: worker, catalog, app report, admin API and panel",()=>{
 assert.match(read("lib/c6-ops-store.mjs"),/recordProblemOutcome\(redis,\{\.\.\.meta,outcome\}\)/);
 assert.match(read("lib/c9-diagnostics.mjs"),/app:"catalog-download"/);
 assert.match(read("lib/c9-diagnostics-api.mjs"),/recordProblemOutcome/);
 assert.match(read("lib/c3-gateway.mjs"),/safePartialSummary\(body\)/);
 assert.match(read("lib/server-vpn-gateway.mjs"),/safePartialSummary\(result\)/);
 const admin=read("lib/c9-admin-diagnostics.mjs");
 assert.match(admin,/readProblemObservability\(redis,days\)/);
 assert.match(admin,/validMutation\(request,cfg\)/);
 assert.match(admin,/problem-state/);assert.match(admin,/support-link/);
 assert.match(admin,/deployment/);
 assert.match(read("app/api/admin/incidents/route.js"),
  /adminDiagnosticsActionRequest/);
 const panel=read("app/admin/admin-diagnostics.jsx");
 assert.match(panel,/observability/);
 assert.match(panel,/top10/);assert.match(panel,/byCause/);
});
