import test from "node:test";
import assert from "node:assert/strict";
import {generateKeyPairSync,sign,randomBytes} from "node:crypto";
import {mkdtemp,writeFile,rename,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {rateClass,bodyLimit,unmetered} from "../lib/v2-routes.mjs";
import {acceptBoundProof} from "../lib/bound-auth.mjs";
import {workBudget} from "../lib/device-security.mjs";
import {proofMessage} from "../lib/v2-proof.mjs";
import {specificError} from "../lib/error-codes.mjs";
import {cachedReadFile,fileCacheStats,clearFileCache} from "../lib/file-cache.mjs";
import {validDifferential,differentialCatalog,sectionHash}
  from "../lib/catalog-differential.mjs";

// --- fake Redis: counts every throttle (eval) and proof reservation ---
function fakeRedis(){
  const counts=new Map(),keys=[];
  return {keys,
    async set(key){keys.push(key);return "OK";},
    async get(){return null;},
    async eval(_script,{keys:[key]}){keys.push(key);
      const n=(counts.get(key)||0)+1;counts.set(key,n);return n;}};
}
const {publicKey,privateKey}=generateKeyPairSync("ec",{namedCurve:"prime256v1"});
const encodedKey=publicKey.export({format:"der",type:"spki"}).toString("base64url");
function proofRequest(op,bytes,bearer="bearer-token"){
  const timestamp=String(Math.floor(Date.now()/1000));
  const nonce=randomBytes(24).toString("base64url").slice(0,32);
  const signature=sign("sha256",
    Buffer.from(proofMessage(op,"1.1.51",timestamp,nonce,bearer,bytes)),
    privateKey).toString("base64url");
  return new Request("https://example.invalid/api/v2/transport",{method:"POST",
    headers:{"x-sp-timestamp":timestamp,"x-sp-nonce":nonce,
      "x-sp-proof":signature,"x-spdecode-app-version":"1.1.51"}});
}
const claims=()=>({jti:"11111111-1111-4111-8111-111111111111",key:encodedKey});

test("op31 ads report is unmetered: no throttle, no budget, never rate-limited",async()=>{
  assert.equal(rateClass(31),"ads");
  assert.ok(unmetered.has(31));
  const redis=fakeRedis(),bytes=Buffer.from(JSON.stringify({token:"x".repeat(32),event:"closed"}));
  for(let i=0;i<50;i++){
    const accepted=await acceptBoundProof(redis,proofRequest(31,bytes),31,bytes,"bearer-token",claims());
    assert.ok(accepted&&!accepted.rateLimited);
  }
  // Only PoP replay reservations were written; zero throttle counters.
  assert.ok(redis.keys.every(k=>k.startsWith("spc2:proof:")));
});

test("ops 7/8 work budget is charged once per request, not twice",async()=>{
  for(const op of [7,8]){
    const redis=fakeRedis(),bytes=Buffer.from(JSON.stringify({reference:"x",consent:true}));
    const mine=claims();
    const accepted=await acceptBoundProof(redis,proofRequest(op,bytes),op,bytes,"bearer-token",mine);
    assert.ok(accepted&&!accepted.rateLimited);
    const afterFirst=redis.keys.length;
    // The import gateway calls workBudget again for the same request.
    assert.equal(await workBudget(redis,mine),true);
    assert.equal(await workBudget(redis,{...mine}),true); // transport claims copy
    assert.equal(redis.keys.length,afterFirst);
    // Exactly: proof + session throttle + key-minute + key-day + global.
    assert.equal(afterFirst,5);
  }
});

test("specific errors are preserved, unknown ones stay generic",()=>{
  assert.deepEqual(specificError(Error("INVALID_WORKER_RESULT")),
    {code:"INVALID_WORKER_RESULT",status:502});
  assert.deepEqual(specificError(Object.assign(Error("x"),{code:"INVALID_WORKER_JSON"})),
    {code:"INVALID_WORKER_JSON",status:502});
  assert.deepEqual(specificError(Error("OUTPUT_OVER_LIMIT")),
    {code:"OUTPUT_TOO_LARGE",status:413});
  assert.deepEqual(specificError(Object.assign(Error("t"),{name:"TimeoutError"})),
    {code:"ENGINE_TIMEOUT",status:504});
  assert.deepEqual(specificError(Error("PROVIDER_STATE_INVALID")),
    {code:"PROVIDER_STATE_INVALID",status:503});
  assert.deepEqual(specificError(new Error("boom at /secret/path")),
    {code:"SERVICE_UNAVAILABLE",status:503});
  assert.deepEqual(specificError(Object.assign(Error("x"),{code:"SOME_UPSTREAM_CODE"})),
    {code:"SERVICE_UNAVAILABLE",status:503});
});

test("policy file cache: hits on identical bytes, sees operator renames",async()=>{
  clearFileCache();
  const root=await mkdtemp(join(tmpdir(),"spdecode-file-cache-"));
  try{
    const path=join(root,"switches.json");
    await writeFile(path,'{"version":1}\n');
    assert.equal(await cachedReadFile(path),'{"version":1}\n');
    assert.equal(await cachedReadFile(path),'{"version":1}\n');
    assert.equal(fileCacheStats().hits,1);
    const tmp=join(root,".tmp");await writeFile(tmp,'{"version":2}\n');
    await rename(tmp,path);
    assert.equal(await cachedReadFile(path),'{"version":2}\n');
    await assert.rejects(()=>cachedReadFile(join(root,"missing.json")),
      error=>error.code==="ENOENT");
  }finally{await rm(root,{recursive:true,force:true});}
});

const fullCatalog=()=>({apiVersion:"v1",catalogVersion:166,recheckAfterSeconds:900,
  formatsSchemaVersion:1,formatDetection:{},formatCount:1,
  formats:[{suffix:"hc"}],textSchemaVersion:1,textCount:0,textFormats:[],
  onlineReferencesSchemaVersion:1,onlineReferenceCount:0,onlineReferenceFormats:[],
  apps:[{id:"app-a",name:"A",iconSha256:"a".repeat(64)},
        {id:"app-b",name:"B",iconSha256:"b".repeat(64)}],
  iconBundle:{version:1,count:0,totalCount:2,icons:[]},unchanged:false});

test("catalog differential: first reply full, second unchanged, then only missing",()=>{
  assert.equal(bodyLimit(10),98304);
  const first=differentialCatalog(fullCatalog(),
    validDifferential({version:1,sectionHashes:{},appHashes:{}}));
  assert.equal(first.unchanged,false);
  assert.equal(first.differential.changedApps.length,2);
  assert.ok(first.formats&&first.textFormats);
  const known={version:1,sectionHashes:first.differential.sectionHashes,
    appHashes:first.differential.appHashes};
  const second=differentialCatalog(fullCatalog(),validDifferential(known));
  assert.equal(second.unchanged,true);
  assert.equal(second.differential.changedApps.length,0);
  assert.deepEqual(second.differential.appOrder,["app-a","app-b"]);
  assert.equal(second.formats,undefined);
  // One app changes, one disappears, formats change: only those come back.
  const changed=fullCatalog();
  changed.apps=[{id:"app-a",name:"A2",iconSha256:"a".repeat(64)}];
  changed.formats=[{suffix:"hc"},{suffix:"ehi"}];
  const third=differentialCatalog(changed,validDifferential(known));
  assert.equal(third.unchanged,false);
  assert.deepEqual(third.differential.changedApps.map(a=>a.id),["app-a"]);
  assert.deepEqual(third.differential.removedAppIds,["app-b"]);
  assert.equal(third.formats.length,2);
  assert.equal(third.textFormats,undefined);
  assert.ok(third.differential.unchangedSections.includes("textFormats"));
  assert.equal(sectionHash(null),third.differential.sectionHashes.compatibleExports);
});

test("catalog differential input validation is strict",()=>{
  assert.equal(validDifferential({version:2}),null);
  assert.equal(validDifferential({version:1,sectionHashes:{apps:"a".repeat(64)}}),null);
  assert.equal(validDifferential({version:1,appHashes:{"Bad Id":"a".repeat(64)}}),null);
  assert.equal(validDifferential({version:1,extra:1}),null);
  assert.ok(validDifferential({version:1}));
});

test("support differential: only messages after the cursor, light summary",async(t)=>{
  let support;
  try{support=await import("../lib/commerce/support.mjs");}
  catch{t.skip("commerce dependencies not installed");return;}
  const env={SPDECODE_SUPPORT_ENCRYPTION_KEY:"a".repeat(64)};
  const threadId="22222222-2222-4222-8222-222222222222";
  const cursorId="33333333-3333-4333-8333-333333333333";
  const newId="44444444-4444-4444-8444-444444444444";
  const at=new Date("2026-12-21T20:00:00Z");
  const db={async query(sql){
    if(sql.includes("UPDATE spdecode_shop.support_threads t SET status='closed'"))
      return {rows:[]};
    if(sql.includes("FROM spdecode_shop.support_threads t")&&sql.includes("last_message_id"))
      return {rows:[{id:threadId,status:"open",last_message_at:at,
        assigned_staff_id:null,last_message_id:newId,unread:1}]};
    if(sql.includes("FROM spdecode_shop.support_threads t"))
      return {rows:[{id:threadId,subject:"s",category:"technical",status:"open",
        last_message_at:at,assigned_staff_id:null,assigned_agent_name:null,
        assigned_agent_role:null,assigned_agent_avatar:null}]};
    if(sql.includes("SELECT id,created_at FROM spdecode_shop.support_messages"))
      return {rows:[{id:cursorId,created_at:at}]};
    if(sql.includes("FROM spdecode_shop.support_messages m"))
      return {rows:[{id:newId,thread_id:threadId,sender_kind:"admin",
        ciphertext:support.encryptMessage(threadId,newId,"admin","hola",{env}),
        created_at:at,agent_name:"SP-DECODE",agent_role:"support",agent_avatar:null}]};
    if(sql.includes("COUNT(*)::integer AS n"))return {rows:[{n:1}]};
    if(sql.includes("support_suspensions"))return {rows:[]};
    if(sql.includes("support_thread_reads"))return {rows:[]};
    throw Error("unexpected query: "+sql.slice(0,80));
  }};
  const summary=await support.supportSummary("user-1",{db,env,redis:null});
  assert.equal(summary.unreadTotal,1);
  assert.equal(summary.threads[0].lastMessageId,newId);
  assert.equal(summary.threads[0].messages,undefined);
  const diff=await support.listUserSupportSince("user-1",threadId,cursorId,
    {db,env,redis:null});
  assert.equal(diff.differential,true);
  assert.equal(diff.reset,false);
  assert.deepEqual(diff.messages.map(m=>m.id),[newId]);
  assert.equal(diff.nextCursor,newId);
  assert.equal(diff.unreadTotal,1);
});
