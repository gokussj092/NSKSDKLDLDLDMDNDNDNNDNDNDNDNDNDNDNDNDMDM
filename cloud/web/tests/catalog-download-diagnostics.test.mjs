import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {recordCatalogDownloadFailure,recordClientCatalogDownloadFailure,readIncidents,sanitizeDiagnostic,catalogDownloadStats} from "../lib/c9-diagnostics.mjs";
class MemoryRedis {
 constructor(){this.records=new Map();this.hashes=new Map();}
 async lPush(k,v){this.records.set(k,[v,...(this.records.get(k)||[])]);return this.records.get(k).length;}
 async lTrim(k,start,stop){this.records.set(k,(this.records.get(k)||[]).slice(start,stop+1));}
 async lRange(k,start,stop){return (this.records.get(k)||[]).slice(start,stop+1);}
 async expire(){return true;}
 async hIncrBy(k,f,n){const h=this.hashes.get(k)||{};h[f]=(h[f]||0)+n;this.hashes.set(k,h);return h[f];}
 async hGetAll(k){return this.hashes.get(k)||{};}
}
test("catalog download failures are recorded sanitized for the admin panel",async()=>{
 const redis=new MemoryRedis();
 const id=await recordCatalogDownloadFailure(redis,{op:19,stage:"dispatch",status:409,
  code:"CATALOG_LEASE_EXPIRED",versionCode:62,sdk:33,appVersion:"1.1.47",
  ip:"203.0.113.9",jti:"secret-session",snapshotId:"a".repeat(64)});
 assert.match(id,/^[0-9a-f-]{36}$/);
 // Identical failure inside the same minute is deduplicated.
 assert.equal(await recordCatalogDownloadFailure(redis,{op:19,stage:"dispatch",status:409,
  code:"CATALOG_LEASE_EXPIRED",versionCode:62,sdk:33}),null);
 await recordCatalogDownloadFailure(redis,{op:2,stage:"admission",status:403,
  code:"PLAY_POLICY_REJECTED",detail:"PLAY_SDK",versionCode:62,sdk:33,appVersion:"1.1.47"});
 // Non-catalog operations and successes are never recorded.
 assert.equal(await recordCatalogDownloadFailure(redis,{op:12,stage:"dispatch",status:503,code:"SERVICE_UNAVAILABLE"}),null);
 assert.equal(await recordCatalogDownloadFailure(redis,{op:20,stage:"dispatch",status:200,code:"OK"}),null);
 const rows=await readIncidents(redis,7);
 assert.equal(rows.length,2);
 const manifest=rows.find(r=>r.operation==="catalog-manifest");
 assert.equal(manifest.format,"catalog-manifest");
 assert.equal(manifest.code,"CATALOG_LEASE_EXPIRED");
 assert.equal(manifest.stage,"dispatch");assert.equal(manifest.status,409);
 assert.equal(manifest.versionCode,62);assert.equal(manifest.sdk,33);
 assert.equal(manifest.appVersion,"1.1.47");assert.equal(manifest.source,"worker");
 const session=rows.find(r=>r.operation==="catalog-session");
 assert.equal(session.detail,"PLAY_SDK");
 const stats=await catalogDownloadStats(redis,7);
 // Counter counts the deduplicated repeat too: manifest seen twice.
 assert.equal(stats.find(r=>r.operation==="catalog-manifest").count,2);
 assert.equal(stats.find(r=>r.operation==="catalog-session").code,"PLAY_POLICY_REJECTED");
 const stored=JSON.stringify([...redis.records]);
 for(const value of ["203.0.113.9","secret-session","a".repeat(64)])assert.ok(!stored.includes(value),value);
});
test("catalog diagnostic fields are allowlisted enums and bounded integers",()=>{
 const raw=sanitizeDiagnostic({service:"serverVpn",format:"catalog-chunk",code:"RATE_LIMITED",
  operation:"../../etc",stage:"evil",status:9999,versionCode:-1,sdk:7,detail:"bad detail!"});
 assert.equal(raw.operation,undefined);assert.equal(raw.stage,undefined);
 assert.equal(raw.status,undefined);assert.equal(raw.versionCode,undefined);
 assert.equal(raw.sdk,undefined);assert.equal(raw.detail,undefined);
});
test("transport records catalog ops and panel renders operation/version",()=>{
 const transport=readFileSync(new URL("../lib/v2-transport.mjs",import.meta.url),"utf8");
 assert.match(transport,/recordCatalogDownloadFailure/);
 assert.match(transport,/\[1,2,10,13,19,20\]\.includes\(catalogDiag\.op\)/);
 assert.match(transport,/sdk:playSignals\(verdict\)\.sdk/);
 const panel=readFileSync(new URL("../app/admin/admin-diagnostics.jsx",import.meta.url),"utf8");
 assert.match(panel,/diag\.catalogErrors/);
 const i18n=readFileSync(new URL("../app/admin/admin-i18n.jsx",import.meta.url),"utf8");
 assert.match(i18n,/Errores descarga de catálogo/);
 assert.match(i18n,/Catalog download errors/);
 assert.match(panel,/catalog-manifest/);
 assert.match(panel,/Android SDK/);
});

test("client-reported catalog download failures land in the same panel store",async()=>{
 const redis=new MemoryRedis();
 const id=await recordClientCatalogDownloadFailure(redis,{stage:"session",code:"RATE_LIMITED",
  status:429,exceptionClass:"Failure",appVersion:"1.1.49",versionCode:64,sdk:33,
  receivedBytes:0,previousCatalogVersion:0,targetCatalogVersion:160,automatic:false,attempt:3,
  privateDnsActive:true,privateDnsAdBlock:true,
  privateDnsServerName:"dns.adguard-dns.com",ip:"203.0.113.9"});
 assert.match(id,/^[0-9a-f-]{36}$/);
 const rows=await readIncidents(redis,7);
 const row=rows.find(r=>r.operation==="catalog-client");
 assert.equal(row.code,"RATE_LIMITED");assert.equal(row.stage,"session");
 assert.equal(row.detail,"PRIVATE_DNS_ADBLOCK");assert.equal(row.exceptionClass,"Failure");
 assert.equal(row.versionCode,64);assert.equal(row.sdk,33);assert.equal(row.source,"user");
 assert.equal(row.previousCatalogVersion,0);assert.equal(row.targetCatalogVersion,160);
 const stats=await catalogDownloadStats(redis,7);
 assert.equal(stats.find(r=>r.operation==="catalog-client").count,1);
 const stored=JSON.stringify([...redis.records]);
 for(const value of ["dns.adguard-dns.com","203.0.113.9"])assert.ok(!stored.includes(value),value);
 // Unknown stage/code collapse to safe enums instead of being stored raw.
 const raw=sanitizeDiagnostic({service:"serverVpn",format:"catalog-client",code:"bad code!",
  operation:"catalog-client",stage:"evil",exceptionClass:"x;drop"});
 assert.equal(raw.code,"OTHER_ERROR");assert.equal(raw.stage,undefined);
 assert.equal(raw.exceptionClass,undefined);
});
