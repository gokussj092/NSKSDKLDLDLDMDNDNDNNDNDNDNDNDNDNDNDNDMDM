import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {recordDetailedFailure,readDetailedFailures,sanitizeDetailedFailure,
 recordAutomaticIncident} from "../lib/c9-diagnostics.mjs";
const read=path=>readFileSync(new URL("../"+path,import.meta.url),"utf8");
class MemoryRedis {
 constructor(){this.records=new Map();this.hashes=new Map();}
 async lPush(k,v){this.records.set(k,[v,...(this.records.get(k)||[])]);return this.records.get(k).length;}
 async lTrim(k,start,stop){this.records.set(k,(this.records.get(k)||[]).slice(start,stop+1));}
 async lRange(k,start,stop){return (this.records.get(k)||[]).slice(start,stop+1);}
 async expire(){return true;}
 async hIncrBy(k,f,n){const h=this.hashes.get(k)||{};h[f]=(h[f]||0)+n;this.hashes.set(k,h);return h[f];}
 async hGetAll(k){return this.hashes.get(k)||{};}
}

test("detailed failures aggregate in spc9:errors with a deduplicated sample, no PII",async()=>{
 const redis=new MemoryRedis();
 const input={section:"server-vpn",app:"mkk-hyper",kind:"cloud",variant:"live",
  code:"REMOTE_DECODER_FAILED",source:"user",appVersion:"1.1.50",versionCode:65,sdk:33,
  filename:"private.hc",password:"secret",ip:"203.0.113.9",url:"https://example.invalid/x"};
 const id=await recordDetailedFailure(redis,input);
 assert.match(id,/^[0-9a-f-]{36}$/);
 // Same tuple inside a minute: aggregate counts it, sample does not repeat.
 assert.equal(await recordDetailedFailure(redis,input),null);
 await recordDetailedFailure(redis,{section:"files",app:"hc",kind:"file",
  variant:"unknown",code:"DECODE_FAILED",source:"worker"});
 await recordDetailedFailure(redis,{section:"server-vpn",app:"mkk-hyper",kind:"cloud",
  variant:"live",code:"REMOTE_RESPONSE_INVALID",source:"worker"});
 const keys=[...redis.hashes.keys()];
 assert.equal(keys.length,1);assert.match(keys[0],/^spc9:errors:\d{4}-\d{2}-\d{2}$/);
 const all=await readDetailedFailures(redis,7);
 assert.equal(all.total,4);
 assert.equal(all.frequent[0].code,"REMOTE_DECODER_FAILED");
 assert.equal(all.frequent[0].count,2);
 assert.equal(all.byApp[0].app,"mkk-hyper");assert.equal(all.byApp[0].count,3);
 assert.equal(all.byApp[0].share,75);assert.equal(all.byApp[0].topCode,"REMOTE_DECODER_FAILED");
 assert.equal(all.sample.length,3);
 assert.equal(all.facets.sections.find(x=>x.value==="server-vpn").count,3);
 assert.equal(all.facets.apps.find(x=>x.value==="hc").count,1);
 const filtered=await readDetailedFailures(redis,7,{app:"hc"});
 assert.equal(filtered.total,1);assert.equal(filtered.rows[0].section,"files");
 assert.equal(filtered.sample.length,1);
 // Facets stay unfiltered so the panel can offer every value.
 assert.ok(filtered.facets.apps.some(x=>x.value==="mkk-hyper"));
 const byCode=await readDetailedFailures(redis,7,{section:"server-vpn",code:"REMOTE_RESPONSE_INVALID"});
 assert.equal(byCode.total,1);
 const stored=JSON.stringify([[...redis.hashes],[...redis.records]]);
 for(const value of ["private.hc","secret","203.0.113.9","example.invalid"])
  assert.ok(!stored.includes(value),value);
 // Unknown enums/slugs collapse instead of being stored raw.
 const raw=sanitizeDetailedFailure({section:"../../etc",app:"Bad App!",kind:"evil",
  variant:"x;drop",code:"bad code",appVersion:"1.1.50;drop",versionCode:-1,sdk:7});
 assert.deepEqual(raw,{section:"other",app:"unknown",kind:"other",variant:"unknown",
  code:"OTHER_ERROR",source:"worker",severity:"error"});
 await assert.rejects(()=>readDetailedFailures(redis,30),/INVALID_RANGE/);
});

test("automatic incidents also feed the detailed per-app aggregate",async()=>{
 const redis=new MemoryRedis();
 await recordAutomaticIncident(redis,"failed",{kind:"server-vpn",format:"mkk-hyper",
  errorCode:"REMOTE_DECODER_FAILED"});
 await recordAutomaticIncident(redis,"failed",{kind:"file",format:"hc",
  errorCode:"PASSWORD_REQUIRED"}); // expected input: never an error
 const all=await readDetailedFailures(redis,7);
 assert.equal(all.total,1);
 assert.equal(all.rows[0].section,"server-vpn");
 assert.equal(all.rows[0].app,"mkk-hyper");
});

test("future type=error reports and admin detailed filters are allowlisted",()=>{
 const api=read("lib/c9-diagnostics-api.mjs");
 assert.match(api,/payload\.type==="error"/);
 assert.match(api,/app,appVersion,code,kind,sdk,section,type,variant,versionCode/);
 assert.match(api,/DETAILED_SECTIONS\.includes\(payload\.section\)/);
 assert.match(api,/spc9:error-report:/);
 assert.match(api,/recordDetailedFailure/);
 const admin=read("lib/c9-admin-diagnostics.mjs");
 assert.match(admin,/readDetailedFailures\(redis,days,filters\)/);
 assert.match(admin,/detailedErrors/);
 assert.match(admin,/DETAILED_KINDS\.includes\(value\)/);
 const panel=read("app/admin/admin-diagnostics.jsx");
 assert.match(panel,/sp-admin-diag-filters/);
 assert.match(panel,/detailed\.frequent/);
 assert.match(panel,/detailed\.byApp/);
 assert.match(panel,/detailed\.sample/);
});

test("panel i18n is ES/EN, per staff, and applied to nav/support/diagnostics/reports",()=>{
 const i18n=read("app/admin/admin-i18n.jsx");
 assert.match(i18n,/spdecode-admin-locale-v1:/);
 assert.match(i18n,/adminLocaleStorageKey\(staffId\)/);
 assert.match(i18n,/localStorage\.setItem\(adminLocaleStorageKey\(staffId\),locale\)/);
 assert.match(i18n,/AdminLocaleSelector/);
 const messages=i18n.slice(i18n.indexOf("ADMIN_MESSAGES"));
 const [es,en]=messages.split("\n en:{");
 const keys=text=>[...text.matchAll(/"([a-z]+\.[a-zA-Z.]+)":/g)].map(m=>m[1]).sort();
 assert.deepEqual(keys(en),keys(es));
 assert.ok(keys(es).length>100);
 for(const file of ["app/admin/admin-nav.jsx","app/admin/admin-support.jsx",
   "app/admin/admin-diagnostics.jsx","app/admin/admin-report.jsx"]){
  const source=read(file);
  assert.match(source,/useAdminI18n/,file);
  assert.doesNotMatch(source,/youtube/i,file);
 }
 const nav=read("app/admin/admin-nav.jsx");
 assert.match(nav,/AdminLocaleProvider staffId=\{staffId\}/);
 assert.match(nav,/AdminLocaleSelector\/>/);
 assert.match(read("app/admin/admin-support.jsx"),/support\.imageReady/);
 assert.match(read("app/admin/admin-report.jsx"),/report\.hourlyTitle/);
});

test("admin theme is AMOLED black/white/dark-red, green only for answered",()=>{
 const css=read("app/admin/admin-theme.css");
 assert.doesNotMatch(css,/youtube/i);
 assert.match(css,/--accent:#991b1b/);
 assert.match(css,/\.sp-admin-frame \.button[^{]*\{[^}]*background:#f7f7f7;color:#000/);
 assert.match(css,/\.sp-chat-status\.answered\{color:#a9e3b8;background:#243729\}/);
 for(const [index,line] of css.split("\n").entries()){
  for(const hex of line.match(/#[0-9a-fA-F]{6}\b/g)||[]){
   const [r,g,b]=[1,3,5].map(i=>parseInt(hex.slice(i,i+2),16));
   const saturated=Math.max(r,g,b)-Math.min(r,g,b)>18;
   const redFamily=r===Math.max(r,g,b)&&r-g>20&&r-b>20;
   assert.ok(!saturated||redFamily||line.includes(".sp-chat-status.answered"),
    `line ${index+1}: ${hex} in ${line.trim()}`);
  }
 }
});

test("support image insert auto-creates table 019 and fails with an explicit code",()=>{
 const support=read("lib/commerce/support.mjs");
 assert.match(support,/CREATE TABLE IF NOT EXISTS spdecode_shop\.support_attachments/);
 assert.match(support,/CREATE INDEX IF NOT EXISTS support_attachments_thread/);
 assert.match(support,/pg_advisory_xact_lock/);
 const ensureAt=support.indexOf("await ensureSupportAttachmentsTable(client);");
 const insertAt=support.indexOf("INSERT INTO spdecode_shop.support_attachments");
 assert.ok(ensureAt>0&&insertAt>ensureAt,"DDL must run before the insert");
 assert.match(support,/fail\('SUPPORT_ATTACHMENT_UNAVAILABLE',503\)/);
 assert.match(support,/pgCode:\/\^\[0-9A-Z\]\{5\}\$\//);
 assert.doesNotMatch(support,/attachment insert failed'[^}]*e\.message/);
 const config=read("lib/commerce/config.mjs");
 assert.match(config,/\[commerce\] request failed/);
 assert.match(config,/pgCode:\/\^\[0-9A-Z\]\{5\}\$\//);
 assert.doesNotMatch(config,/request failed'[^}]*e\.message/);
 // Runtime DDL matches the shipped migration's table definition.
 const migration=read("sql/019_support_attachments.sql");
 for(const fragment of ["message_id uuid NOT NULL UNIQUE","thread_id uuid NOT NULL",
   "mime_type varchar(16) NOT NULL","sha256 char(64) NOT NULL"])
  assert.ok(support.includes(fragment)&&migration.includes(fragment),fragment);
});
