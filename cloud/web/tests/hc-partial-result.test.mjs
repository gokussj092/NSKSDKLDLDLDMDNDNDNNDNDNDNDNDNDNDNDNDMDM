import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {gunzipSync} from "node:zlib";
import {test} from "node:test";
import {allowsHcPartial} from "../lib/hc-partial-result.mjs";
import {fetchWorker} from "../lib/c3-gateway.mjs";

const wrapper=JSON.parse(readFileSync(new URL("../../../tests/golden/hc_legacy57.json",import.meta.url)));
const fixture=JSON.parse(gunzipSync(Buffer.from(wrapper.payload,"base64")));
const report=fixture.cases.unresolved.expected;
const response=()=>({status:"success",format:"hc",isPartial:true,warnings:["HC_UNRESOLVED_FIELDS"],
  structuredJson:structuredClone(report),rawText:JSON.stringify(report,null,2)+"\n"});
const payload={format:"hc",dataBase64:"YWJj"};
process.env.WORKER_INTERNAL_URL="http://decoder-worker:8787";
const forward=result=>({fetchImpl:async()=>Response.json(result)});

test("HC worker gateway retains the full authenticated record with its explicit unresolved slot",async()=>{
  const result=response();
  assert.equal(allowsHcPartial("file",payload,result),true);
  const reply=await fetchWorker("file",payload,{workerToken:"test-only"},forward(result));
  assert.equal(reply.status,200);
  const actual=await reply.json();
  assert.equal(actual.isPartial,true);
  assert.deepEqual(actual.structuredJson,report);
  assert.deepEqual(JSON.parse(actual.rawText),report);
});

test("HC partial exception rejects truncation, mismatched JSON and unknown partial shapes",async()=>{
  const edits=[
    x=>{x.rawText=x.rawText.slice(0,-10);},
    x=>{x.structuredJson.Config.v2rayConfig="changed";},
    x=>{delete x.structuredJson.Config.psiphon;},
    x=>{x.structuredJson.UnresolvedFields[0].index=26;},
    x=>{x.structuredJson.UnresolvedFields.push({index:0});},
    x=>{x.structuredJson.Metadata.envelope.verCfg=58;},
    x=>{x.structuredJson.Metadata.config.verApp=566;},
    x=>{x.warnings=[];},
    x=>{x.warnings.push("OTHER_FAILURE");},
    x=>{x.format="tls";},
    x=>{x.structuredJson.Config.psiphon="invented";},
  ];
  for(const edit of edits){
    const result=response();edit(result);
    assert.equal(allowsHcPartial("file",payload,result),false);
    await assert.rejects(fetchWorker("file",payload,{workerToken:"test-only"},forward(result)),/INVALID_WORKER_RESULT/);
  }
  assert.equal(allowsHcPartial("text",payload,response()),false);
  assert.equal(allowsHcPartial("file",{format:"tls"},response()),false);
});

// CAT 163: honest partials on live/file/text routes pass the gateway
// labelled, not blocked; invalid shapes and complete claims that
// contradict sealed-field evidence stay rejected.
const partialDoc=()=>({Version:"1",Servers:[{Name:"synthetic"}],Networks:[{Name:"synthetic"}],
  decryptionStatus:{complete:false,unresolvedFields:2,
    locations:["Servers[0].Payload"]}});
const partialResult=extra=>{const structuredJson=partialDoc();
  return {status:"success",isPartial:true,
    warnings:["ENCRYPTED_FIELDS_PENDING"],structuredJson,
    rawText:JSON.stringify(structuredJson),...extra};};

test("gateway accepts honest partials on live, file and text routes",async()=>{
  for(const providerId of ["bee-vpn","deeptune-vpn","at-net-vpn","reg-tunnel","mm-tunnel"]){
    const reply=await fetchWorker("server-vpn",{providerId,dataBase64:"YWJj"},
      {workerToken:"test-only"},
      forward(partialResult({kind:"vpn_catalog",providerId})));
    assert.equal(reply.status,200,providerId);
    assert.equal((await reply.json()).isPartial,true,providerId);
  }
  for(const format of ["awg","osp","kvpn","onessh","flex","tcx"]){
    const reply=await fetchWorker("file",{format,dataBase64:"YWJj"},
      {workerToken:"test-only"},forward(partialResult({format})));
    assert.equal(reply.status,200,format);
    assert.equal((await reply.json()).isPartial,true,format);
  }
  const text=await fetchWorker("text",{text:"synthetic://x"},
    {workerToken:"test-only"},forward(partialResult({kind:"text"})));
  assert.equal(text.status,200);
  assert.equal((await text.json()).isPartial,true);
});

test("gateway rejects invalid partials and mislabelled completes",async()=>{
  const noWarning=partialResult({kind:"vpn_catalog",providerId:"bee-vpn"});
  noWarning.warnings=[];
  await assert.rejects(fetchWorker("server-vpn",
    {providerId:"bee-vpn",dataBase64:"YWJj"},{workerToken:"test-only"},
    forward(noWarning)),/INVALID_WORKER_RESULT/);
  const corrupt=partialResult({format:"awg"});
  corrupt.rawText=corrupt.rawText.slice(0,-5);
  await assert.rejects(fetchWorker("file",{format:"awg",dataBase64:"YWJj"},
    {workerToken:"test-only"},forward(corrupt)),/INVALID_WORKER_RESULT/);
  const mislabelled=partialResult({format:"awg"});
  mislabelled.isPartial=false;mislabelled.warnings=[];
  await assert.rejects(fetchWorker("file",{format:"awg",dataBase64:"YWJj"},
    {workerToken:"test-only"},forward(mislabelled)),/INVALID_WORKER_RESULT/);
});
