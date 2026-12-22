// Protocol alignment 2026-12-21: the Android fronts send batched ads
// reports (op31 {events:[...]}), batched error telemetry
// ({type:"error-batch",reports:[...]}), support differential sync
// (POST action:"sync"/"unread" with cursor + waitMs) and app-analysis
// status long-poll (waitMs/since*). The server accepts all of them
// while every legacy shape keeps working unchanged.
import test from "node:test";
import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {readFile} from "node:fs/promises";
import {PGlite} from "@electric-sql/pglite";
import {bodyLimit,rateClass,unmetered} from "../lib/v2-routes.mjs";
import {bindVerifiedRequest} from "../lib/v2-bound-request.mjs";

const sha256=value=>createHash("sha256").update(value,"utf8").digest("hex");
const jsonRequest=(body,url="https://example.invalid/api/v2/transport")=>
 new Request(url,{method:"POST",headers:{"content-type":"application/json"},
  body:JSON.stringify(body)});

test("batched bodies fit their op limits; ads stay unmetered",()=>{
 assert.equal(rateClass(31),"ads");
 assert.ok(unmetered.has(31));
 // 32 Android reports (token<=128 + event + reason) plus account token.
 assert.ok(bodyLimit(31)>=32*220+1024);
 // 20 sanitized error reports.
 assert.ok(bodyLimit(15)>=20*260);
 assert.equal(bodyLimit(10),98304); // catalog differential unchanged
});

test("op31 accepts {events:[...]} batch and legacy single report",async()=>{
 const {adsReportRequest,deviceHashOf}=
  await import("../lib/commerce/ads-policy.mjs");
 const pg=new PGlite();
 const query=async(sql,params=[])=>{
  const r=await pg.query(sql,params);
  return {rows:r.rows,rowCount:r.rows.length||r.affectedRows||0};
 };
 const db={query,connect:async()=>({query,release(){}})};
 try{
  await pg.exec("CREATE SCHEMA spdecode_shop;");
  await pg.exec(await readFile(
   new URL("../sql/018_ads_policy.sql",import.meta.url),"utf8"));
  const claims={hpke:true,scope:"decode",
   key:"device-key-material-0123456789abcdef",versionCode:66};
  const deviceHash=deviceHashOf(claims);
  await db.query(`INSERT INTO spdecode_shop.ads_state(device_hash)
   VALUES($1)`,[deviceHash]);
  const tokens=["a".repeat(40),"b".repeat(40),"c".repeat(40)];
  for(const token of tokens)
   await db.query(`INSERT INTO spdecode_shop.ads_tokens
    (token_digest,device_hash,state,expires_at)
    VALUES($1,$2,'issued',now()+interval '1 hour')`,
    [sha256(token),deviceHash]);
  const options={adsDb:db,env:{SPDECODE_ADS_SERVER_POLICY_ENABLED:"true"}};
  // Batch: two real reports + one poison (unknown token). Definitive
  // per-event rejection must not fail the batch or block the queue.
  const batch=jsonRequest({events:[
   {token:tokens[0],event:"displayed"},
   {token:"z".repeat(40),event:"closed"},
   {token:tokens[1],event:"skipped",reason:"no_fill"},
  ]});
  bindVerifiedRequest(batch,claims);
  const batchReply=await adsReportRequest(batch,options);
  assert.equal(batchReply.status,200);
  const batchBody=await batchReply.json();
  assert.equal(batchBody.ads.batch,true);
  assert.equal(batchBody.ads.accepted,2);
  assert.deepEqual(batchBody.ads.results.map(r=>r.ok),[true,false,true]);
  assert.equal(batchBody.ads.results[1].code,"ADS_TOKEN_NOT_FOUND");
  // Idempotent retry of the same batch: duplicates, still 200.
  const retry=jsonRequest({events:[{token:tokens[0],event:"displayed"}]});
  bindVerifiedRequest(retry,claims);
  const retryBody=await (await adsReportRequest(retry,options)).json();
  assert.equal(retryBody.ads.results[0].duplicate,true);
  // Legacy single shape (old APKs) unchanged.
  const single=jsonRequest({token:tokens[2],event:"closed"});
  bindVerifiedRequest(single,claims);
  const singleReply=await adsReportRequest(single,options);
  assert.equal(singleReply.status,200);
  assert.deepEqual((await singleReply.json()).ads,
   {state:"closed",duplicate:false});
  // Malformed batch shapes reject as INVALID_REQUEST (client falls
  // back to singles only for this), never 429.
  for(const bad of [{events:[]},{events:[{token:tokens[0],event:"closed",x:1}]},
      {events:Array.from({length:129},()=>({token:tokens[0],event:"closed"}))}]){
   const request=jsonRequest(bad);
   bindVerifiedRequest(request,claims);
   assert.equal((await adsReportRequest(request,options)).status,400);
  }
 }finally{await pg.close();}
});

test("telemetry accepts error-batch, charged once, legacy error intact",async()=>{
 Object.assign(process.env,{
  CLOUD_API_ENABLED:"true",CLOUD_WORKER_TOKEN:"w".repeat(40),
  CLOUD_SESSION_SIGNING_KEY:"s".repeat(40),
  CLOUD_GOOGLE_PLAY_PACKAGE:"com.ghostdeveloper.spdecode",
  CLOUD_BETA_ADMISSION_ENABLED:"true",
  CLOUD_REDIS_URL:"redis://127.0.0.1:6379",CLOUD_TRUST_PROXY:"true"});
 const {diagnosticRequest}=await import("../lib/c9-diagnostics-api.mjs");
 let throttleCharges=0;
 const redis={
  async eval(){throttleCharges++;return 1;},
  async hIncrBy(){return 1;},async expire(){return true;},
  async lPush(){return 1;},async lTrim(){return true;},
  async hSet(){return 1;},async hGetAll(){return {};},
 };
 const report=code=>({type:"error",section:"cloud",app:"unknown",
  kind:"cloud",variant:"unknown",code,appVersion:"1.1.51",
  versionCode:66,sdk:35});
 const batch=jsonRequest({type:"error-batch",
  reports:[report("CLOUD_TIMEOUT"),report("CATALOG_DOWNLOAD_FAILED"),
   report("OPERATION_FAILED")]});
 bindVerifiedRequest(batch,{jti:randomUUID()});
 const reply=await diagnosticRequest(batch,{storeProvider:async()=>redis});
 assert.equal(reply.status,201);
 const body=await reply.json();
 assert.equal(body.accepted,3);
 assert.equal(body.reportIds.length,3);
 assert.equal(throttleCharges,1); // one charge for the whole queue
 // A malformed entry rejects the batch shape; nothing partial.
 const bad=jsonRequest({type:"error-batch",
  reports:[report("CLOUD_TIMEOUT"),{type:"error",code:"x"}]});
 bindVerifiedRequest(bad,{jti:randomUUID()});
 assert.equal((await diagnosticRequest(bad,
  {storeProvider:async()=>redis})).status,400);
 // Legacy single error report unchanged.
 const single=jsonRequest(report("EXPORT_FAILED")); // distinct: 60s sample dedup
 bindVerifiedRequest(single,{jti:randomUUID()});
 const singleReply=await diagnosticRequest(single,
  {storeProvider:async()=>redis});
 assert.equal(singleReply.status,201);
 assert.match((await singleReply.json()).reportId,/^[0-9a-f-]{36}$/);
});

test("support sync: cursor delta, unread, reset on invalid cursor",async()=>{
 const support=await import("../lib/commerce/support.mjs");
 const env={SPDECODE_SUPPORT_ENCRYPTION_KEY:"a".repeat(64)};
 const threadId="22222222-2222-4222-8222-222222222222";
 const firstId="33333333-3333-4333-8333-333333333333";
 const replyId="44444444-4444-4444-8444-444444444444";
 const at=new Date("2026-12-21T20:00:00Z");
 let replied=false;
 const threadRow=()=>({id:threadId,subject:"Decoder",category:"technical",
  status:replied?"answered":"open",last_message_at:at,
  assigned_staff_id:null,assigned_agent_name:null,assigned_agent_role:null,
  assigned_agent_avatar:null,staff_read_at:null,
  last_message_id:replied?replyId:firstId,unread:replied?1:0});
 const db={async query(sql){
  if(sql.includes("SET status='closed'"))return {rows:[]};
  if(sql.includes("support_suspensions"))return {rows:[]};
  if(sql.includes("SELECT id,created_at FROM spdecode_shop.support_messages"))
   return {rows:[{id:firstId,created_at:at}]};
  if(sql.includes("FROM spdecode_shop.support_threads t"))
   return {rows:[threadRow()]};
  if(sql.includes("FROM spdecode_shop.support_messages m"))
   return {rows:[{id:replyId,thread_id:threadId,sender_kind:"admin",
    ciphertext:support.encryptMessage(threadId,replyId,"admin","hola",{env}),
    created_at:at,agent_name:"SP-DECODE",agent_role:"support",
    agent_avatar:null}]};
  if(sql.includes("support_thread_reads"))return {rows:[]};
  throw Error("unexpected query: "+sql.slice(0,80));
 }};
 const options={db,env,redis:null};
 const unread=await support.supportUnread("user-1",options);
 assert.equal(unread.unreadTotal,0);
 assert.ok(unread.cursor);
 // Nothing changed: empty delta, same unread, cursor returned.
 const idle=await support.syncUserSupport("user-1",
  {cursor:unread.cursor,waitMs:0},options);
 assert.deepEqual(idle.threads,[]);
 assert.deepEqual(idle.messages,[]);
 assert.equal(idle.unreadTotal,0);
 // Staff reply lands: only the changed summary + the new message.
 replied=true;
 const delta=await support.syncUserSupport("user-1",
  {cursor:unread.cursor,waitMs:0},options);
 assert.equal(delta.threads.length,1);
 assert.equal(delta.threads[0].status,"answered");
 assert.equal(delta.threads[0].unread,1);
 assert.deepEqual(delta.messages.map(m=>[m.id,m.threadId,m.text]),
  [[replyId,threadId,"hola"]]);
 assert.equal(delta.unreadTotal,1);
 assert.notEqual(delta.cursor,unread.cursor);
 // Invalid cursor: reset with the full inbox shape, never a bare 400.
 const reset=await support.syncUserSupport("user-1",
  {cursor:"not-a-cursor",waitMs:0},options);
 assert.equal(reset.reset,true);
 assert.ok(Array.isArray(reset.threads));
 assert.ok(reset.cursor);
});

test("app-analysis status long-poll waits for change, legacy immediate",async()=>{
 const {appAnalysisRequest}=await import("../lib/app-analysis-v2.mjs");
 const jobId=randomUUID(),accountId=randomUUID();
 let status="ANALYZING",progress=10;
 const row=()=>({job_id:jobId,account_id:accountId,
  device_key_hash:sha256("device-key-material-0123456789abcdef"),
  status,phase_code:"analyzing",progress_percent:progress,
  received_bytes:5,input_bytes:5,filename:"a.apk",package_name:null,
  app_name:null,credit_state:"held",error_code:null,needs_token:false,
  is_new_catalog_candidate:false,result_bytes:null,result_sha256:null,
  result_servers:null,result_networks:null,expires_at:null,
  created_at:new Date(),updated_at:new Date("2026-12-21T20:00:00Z")});
 const db={async query(sql){
  if(sql.includes("app_analysis_events"))return {rows:[]};
  return {rows:[row()]};
 }};
 const claims={hpke:true,scope:"decode",
  key:"device-key-material-0123456789abcdef"};
 const options={db,authenticate:async()=>accountId,env:{}};
 // Legacy status (no waitMs): immediate JobView, no longPoll fields.
 const legacy=jsonRequest({jobId,accountToken:"t"});
 bindVerifiedRequest(legacy,claims);
 const legacyBody=await (await appAnalysisRequest(legacy,29,options)).json();
 assert.equal(legacyBody.status,"ANALYZING");
 assert.equal(legacyBody.longPoll,undefined);
 // Long-poll with no change: held, then unchanged:true.
 const started=Date.now();
 const idle=jsonRequest({jobId,accountToken:"t",waitMs:400,
  sinceStatus:"ANALYZING",sinceProgressPercent:10,
  sinceUpdatedAt:"2026-12-21T20:00:00.000Z"});
 bindVerifiedRequest(idle,claims);
 const idleBody=await (await appAnalysisRequest(idle,29,options)).json();
 assert.equal(idleBody.longPoll,true);
 assert.equal(idleBody.unchanged,true);
 assert.ok(Date.now()-started>=350);
 // Change during the wait wakes it early with unchanged:false.
 const waiting=jsonRequest({jobId,accountToken:"t",waitMs:5000,
  sinceStatus:"ANALYZING",sinceProgressPercent:10,
  sinceUpdatedAt:"2026-12-21T20:00:00.000Z"});
 bindVerifiedRequest(waiting,claims);
 setTimeout(()=>{progress=55;},150);
 const wakeStarted=Date.now();
 const wakeBody=await (await appAnalysisRequest(waiting,29,options)).json();
 assert.equal(wakeBody.unchanged,false);
 assert.equal(wakeBody.progressPercent,55);
 assert.ok(Date.now()-wakeStarted<4000);
});
