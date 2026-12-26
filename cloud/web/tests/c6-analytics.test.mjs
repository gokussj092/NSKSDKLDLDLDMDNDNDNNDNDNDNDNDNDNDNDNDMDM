import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {test} from "node:test";
import {randomBytes,scryptSync} from "node:crypto";
import {adminLogin} from "../lib/c6-admin-auth.mjs";
import {reportRequest} from "../lib/c6-admin-api.mjs";
import {recordWorkerResult,usageReport,safeFormat,safeErrorCode,resetErrorBaselines,REPORT_RETENTION_DAYS,REPORT_WINDOWS} from "../lib/c6-ops-store.mjs";
import {errorPurgeKeys,PURGE_RETENTION_DAYS} from "../lib/c15-admin-operations.mjs";

class RedisFake {
  constructor(){this.kv=new Map();this.hash=new Map();this.counter=new Map();this.expirations=[];this.lists=new Map();}
  async get(key){return this.kv.get(key)??null;}
  async set(key,value,opts={}){if(opts.NX&&this.kv.has(key))return null;this.kv.set(key,value);return "OK";}
  async eval(script,opts){if(script.includes("spdecode:throttle:v1"))return this.incr(opts.keys[0]);throw Error("Unsupported Lua");}
  async incr(key){const n=(this.counter.get(key)||0)+1;this.counter.set(key,n);return n;}
  async expire(key,seconds){this.expirations.push([key,seconds]);return 1;}
  async hSet(key,field,value){const map=this.hash.get(key)||{};map[field]=value;this.hash.set(key,map);return 1;}
  async lPush(key,value){this.lists.set(key,[value,...(this.lists.get(key)||[])]);return 1;}
  async lTrim(key,a,b){this.lists.set(key,(this.lists.get(key)||[]).slice(a,b+1));return 1;}
  async hIncrBy(key,field,amount){
    const map=this.hash.get(key)||{};
    map[field]=(map[field]||0)+amount;this.hash.set(key,map);
    return map[field];
  }
  async hGetAll(key){return this.hash.get(key)||{};}
  async mGet(keys){return keys.map(k=>String(this.counter.get(k)||0));}
  multi(){
    const commands=[];const obj={
      incr:(...args)=>{commands.push(["incr",...args]);return obj;},
      hIncrBy:(...args)=>{commands.push(["hIncrBy",...args]);return obj;},
      hSet:(...args)=>{commands.push(["hSet",...args]);return obj;},
      expire:(...args)=>{commands.push(["expire",...args]);return obj;},
      exec:async()=>{for(const [method,...args] of commands)await this[method](...args);return [];}
    };return obj;
  }
}
test("seven-day analytics tracks sanitized extensions, bytes and error buckets",async()=>{
  const redis=new RedisFake();
  await recordWorkerResult(redis,"success",{kind:"file",format:"hc",bytes:234});
  await recordWorkerResult(redis,"failed",{kind:"file",format:"hc",bytes:100,errorCode:"AUTH_FAILED"});
  await recordWorkerResult(redis,"success",{kind:"file",format:"npvs",bytes:450});
  await recordWorkerResult(redis,"failed",{kind:"file",format:"random_unrecognized",bytes:15,errorCode:"UNSUPPORTED_FORMAT"});
  await recordWorkerResult(redis,"success",{kind:"text",bytes:10});
  await recordWorkerResult(redis,"failed",{kind:"catalog",bytes:80,errorCode:"ENGINE_TIMEOUT"});
  const report=await usageReport(redis,7);
  assert.equal(report.totalDecodes,5);
  assert.equal(report.successfulDecodes,3);
  assert.equal(report.failedDecodes,1);
  assert.equal(report.warnings,1);
  assert.equal(report.inputBytes,789);
  assert.deepEqual(report.extensions.find(x=>x.extension==="hc"),{
    extension:"hc",successfulDecodes:1,failedDecodes:0,attempts:1});
  assert.equal(report.extensions.find(x=>x.extension==="other").warnings,1);
  assert.equal(report.extensions.find(x=>x.extension==="other").failedDecodes,0);
  assert.ok(!report.errors.some(x=>x.code==="AUTH_FAILED"));
  assert.ok(!report.incidents.some(x=>x.code==="AUTH_FAILED"));
  assert.equal(report.daily.reduce((n,d)=>n+d.successfulDecodes,0),3);
  const keys=[...redis.hash.keys()].join(" ");
  assert.doesNotMatch(keys,/password|ip|filename|payload|dataBase64/);
  assert.equal((await usageReport(redis,1)).totalDecodes,5);
});
test("untrusted extension and error strings cannot create arbitrary Redis labels",()=>{
  assert.equal(safeFormat("file","../../secrets","DECODE_FAILED"),"other");
  assert.equal(safeFormat("file","_bad","DECODE_FAILED"),"other");
  assert.equal(safeFormat("file","unknown_valid","UNSUPPORTED_FORMAT"),"other");
  assert.equal(safeFormat("ehi","untrusted"),"ehi");
  assert.equal(safeFormat("catalog","untrusted"),"nur-catalog");
  assert.equal(safeErrorCode("password=secret-file-content"),"OTHER_ERROR");
});
test("report API requires signed admin session, never supports public or malformed access",async()=>{
  const salt=randomBytes(16),password="long-password-used-for-ci-tests-123";
  Object.assign(process.env,{
    CLOUD_ADMIN_ENABLED:"true",CLOUD_TRUST_PROXY:"true",
    CLOUD_ADMIN_USERNAME:"testoperator",
    CLOUD_ADMIN_PASSWORD_SCRYPT:"scrypt$16384$8$1$"+salt.toString("hex")+"$"+
      scryptSync(password,salt,64,{N:16384,r:8,p:1,maxmem:32*1024*1024}).toString("hex"),
    CLOUD_ADMIN_SESSION_KEY:"a".repeat(64),
    CLOUD_ADMIN_PUBLIC_ORIGIN:"https://panel.example.test",
    CLOUD_REDIS_URL:"redis://redis:6379"
  });
  const redis=new RedisFake(),args={storeProvider:async()=>redis};
  const url="https://panel.example.test/api/admin/reports";
  const guest=await reportRequest(new Request(url),args);
  assert.equal(guest.status,401);
  const invalid=await reportRequest(new Request(url+"?days=365"),args);
  assert.equal(invalid.status,401);
  const request=new Request("https://panel.example.test/api/admin/login",{
    method:"POST",headers:{"origin":"https://panel.example.test",
      "x-spdecode-admin-action":"1","content-type":"application/json"}
  });
  const logged=await adminLogin(redis,request,"testoperator",password);
  assert.ok(logged.token);
  const cookie="spdecode_admin_session="+logged.token;
  const call=async u=>reportRequest(new Request(u,{headers:{cookie}}),args);
  assert.equal((await call(url+"?days=365")).status,400);
  assert.equal((await call(url+"?days=7&foo=bar")).status,400);
  assert.equal((await call(url+"?days=30")).status,200);
  assert.equal((await call(url+"?days=90")).status,200);
  const reportResponse=await call(url+"?days=7");
  assert.equal(reportResponse.status,200);
  assert.match(reportResponse.headers.get("cache-control"),/no-store/);
  const body=await reportResponse.json();
  assert.equal(body.report.privacy,"anonymous_aggregate_counters");
  assert.equal(JSON.stringify(body).includes(password),false);
});

test("file and Server VPN success/failure diagnostics are counted separately without storing payloads",async()=>{
  const redis=new RedisFake();
  await recordWorkerResult(redis,"success",{kind:"file",format:"npvs",bytes:200});
  await recordWorkerResult(redis,"failed",{kind:"file",format:"hc",bytes:100,errorCode:"AUTH_FAILED"});
  await recordWorkerResult(redis,"failed",{kind:"server-vpn",format:"tunneltweak",bytes:400,errorCode:"ENGINE_TIMEOUT"});
  await recordWorkerResult(redis,"success",{kind:"server-vpn",format:"nur-tunnel",bytes:300});
  await recordWorkerResult(redis,"failed",{kind:"ehi",bytes:200,errorCode:"REMOTE_DECODER_FAILED"});
  const result=await usageReport(redis,7);
  const lookup=id=>result.serviceBreakdown.find(s=>s.service===id);
  assert.deepEqual(lookup("files"),{service:"files",successfulDecodes:1,failedDecodes:0,attempts:1});
  assert.deepEqual(lookup("httpInjector"),{service:"httpInjector",successfulDecodes:0,failedDecodes:1,attempts:1});
  assert.deepEqual(lookup("serverVpn"),{service:"serverVpn",successfulDecodes:1,failedDecodes:1,attempts:2});
  assert.ok(result.extensions.some(e=>e.extension==="vpn-tunneltweak"&&e.failedDecodes===1));
  assert.ok(result.serviceErrors.some(e=>e.service==="serverVpn"&&e.code==="ENGINE_TIMEOUT"));
  assert.equal(result.hourlyLast48.length,48);
  assert.equal(result.hourlyLast48.reduce((n,h)=>n+h.successfulDecodes+h.failedDecodes,0),4);
  assert.ok(![...redis.hash.keys()].join(" ").includes("password"));
  assert.equal(safeFormat("server-vpn","../private"),"vpn-other");
  assert.equal(safeFormat("server-vpn","nur-tunnel"),"vpn-nur-tunnel");
});

test("expected credential and recipient outcomes stay out of engine failure analytics",async()=>{
  const redis=new RedisFake();
  for(const code of ["PASSWORD_REQUIRED","AUTH_FAILED","INVALID_CREDENTIALS",
    "PRIVATE_KEY_REQUIRED","RECIPIENT_MISMATCH","NPVS_PROTECTION_UNSUPPORTED"]){
    await recordWorkerResult(redis,"failed",{
      kind:"file",format:"npvs",bytes:110,errorCode:code
    });
  }
  await recordWorkerResult(redis,"failed",{
    kind:"file",format:"npvs",bytes:110,errorCode:"DECODE_FAILED"
  });
  const report=await usageReport(redis,7);
  assert.equal(report.totalDecodes,1);
  assert.equal(report.failedDecodes,0);
  assert.equal(report.warnings,1);
  assert.ok(!report.errors.some(x=>["AUTH_FAILED","PRIVATE_KEY_REQUIRED"].includes(x.code)));
  assert.ok(!report.incidents.some(x=>x.code==="PRIVATE_KEY_REQUIRED"));
});

test("admin overview, analytics, diagnostics and services have distinct responsibilities",()=>{
 const read=path=>readFileSync(new URL(path,import.meta.url),"utf8");
 const home=read("../app/admin/page.jsx");
 const analytics=read("../app/admin/analytics/page.jsx");
 const issues=read("../app/admin/reports/page.jsx");
 const system=read("../app/admin/system/page.jsx");
 const dashboard=read("../app/admin/admin-dashboard.jsx");
 const report=read("../app/admin/admin-report.jsx");
 const ops=read("../app/admin/admin-observability.jsx");
 assert.match(home,/AdminDashboard mode="overview"/);
 assert.doesNotMatch(home,/AdminReport/);
 assert.match(system,/AdminDashboard mode="infrastructure"/);
 assert.doesNotMatch(system,/AdminObservability/);
 assert.match(read("../app/admin/observability/page.jsx"),/AdminObservability mode="system"/);
 assert.match(read("../app/admin/alerts/page.jsx"),/AdminObservability mode="alerts"/);
 assert.match(read("../app/admin/performance/page.jsx"),/AdminObservability mode="performance"/);
 assert.match(analytics,/AdminReport view="analytics"/);
 assert.match(issues,/AdminReport view="reports"/);
 assert.match(dashboard,/mode==="overview"/);
 assert.match(dashboard,/sp-admin-provider-tools/);
 assert.match(report,/sp-admin-filter-grid/);
 assert.match(report,/downloadAggregateCsv/);
 assert.match(report,/view==="reports"&&<button/);
 assert.match(ops,/mode==="alerts"&&<Panel title="Alertas/);
 assert.match(ops,/mode==="system"&&<Panel title="Estado/);
 assert.match(ops,/mode==="system"&&<Panel title="Historial/);
});

test("CSV uses aggregate rows and neutralizes spreadsheet formula prefixes",()=>{
 const report=readFileSync(new URL("../app/admin/admin-report.jsx",import.meta.url),"utf8");
 assert.match(report,/function safeCsvCell/);
 assert.match(report,/replace\(\/\^\[=\+\\-@\]\//);
 assert.match(report,/row\.extension,row\.attempts,row\.successfulDecodes,row\.failedDecodes/);
 assert.doesNotMatch(report,/row\.rawText|row\.password|row\.privateKey|row\.dataBase64/);
 assert.match(report,/text\/csv;charset=utf-8/);
});


test("month and 3-month windows read retained aggregates, retention is 93 days",async()=>{
  assert.deepEqual([...REPORT_WINDOWS],[1,7,30,90]);
  assert.equal(REPORT_RETENTION_DAYS,93);
  const redis=new RedisFake();
  const dayAgo=n=>new Date(Date.now()-n*86400000).toISOString().slice(0,10);
  // Seed retained daily hashes directly: 45 and 89 days ago.
  redis.hash.set("spc6:telemetry:"+dayAgo(45),{
    attempts:"3",success:"2",failed:"1",bytes:"300",
    "format:hc:attempts":"3","format:hc:success":"2","format:hc:failed":"1",
    "formatError:hc:ENGINE_TIMEOUT":"1"});
  redis.hash.set("spc6:telemetry:"+dayAgo(89),{
    attempts:"1",success:"1",bytes:"50",
    "format:hc:attempts":"1","format:hc:success":"1"});
  const month=await usageReport(redis,30);
  assert.equal(month.daily.length,30);
  assert.equal(month.window,"last_30_utc_days");
  assert.equal(month.totalDecodes,0); // 45-day-old data is outside the month window
  const quarter=await usageReport(redis,90);
  assert.equal(quarter.daily.length,90);
  assert.equal(quarter.window,"last_90_utc_days");
  assert.equal(quarter.retentionDays,93);
  assert.equal(quarter.totalDecodes,4);
  assert.equal(quarter.successfulDecodes,3);
  assert.equal(quarter.failedDecodes,1);
  assert.equal(quarter.inputBytes,350);
  await assert.rejects(usageReport(redis,365),/INVALID_REPORT_WINDOW/);
  await assert.rejects(usageReport(redis,14),/INVALID_REPORT_WINDOW/);
  // New writes expire after 93 days so the long windows keep accumulating.
  await recordWorkerResult(redis,"success",{kind:"file",format:"hc",bytes:10});
  assert.ok(redis.expirations.some(([,seconds])=>seconds===93*86400));
  assert.ok(!redis.expirations.some(([,seconds])=>seconds===8*86400));
});

test("error reset baseline covers 90 days and purge keys cover 93 days",async()=>{
  const redis=new RedisFake();
  const dayAgo=n=>new Date(Date.now()-n*86400000).toISOString().slice(0,10);
  redis.hash.set("spc6:telemetry:"+dayAgo(45),{
    attempts:"2",success:"1",failed:"1",
    "format:hc:attempts":"2","format:hc:success":"1","format:hc:failed":"1",
    "formatError:hc:ENGINE_TIMEOUT":"1"});
  assert.equal((await usageReport(redis,90)).failedDecodes,1);
  const reset=await resetErrorBaselines(redis,{scope:"all"});
  assert.ok(reset.formatsReset>=1);
  // The 45-day-old error stays hidden in the 90-day view after reset.
  assert.equal((await usageReport(redis,90)).failedDecodes,0);
  assert.ok(redis.expirations.some(([key,seconds])=>
    key==="spc6:error-baselines"&&seconds===93*86400));
  assert.equal(PURGE_RETENTION_DAYS,93);
  const keys=errorPurgeKeys();
  assert.equal(keys.length,93*4+2);
  assert.ok(keys.includes("spc6:telemetry:"+dayAgo(92)));
  assert.ok(keys.includes("spc14:obs:"+dayAgo(92)));
  assert.deepEqual(keys.slice(-2),["spc6:error-baselines","spc14:alerts"]);
});
