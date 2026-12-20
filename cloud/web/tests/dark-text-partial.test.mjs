import assert from "node:assert/strict";
import {test} from "node:test";
import {allowsDarkTextPartial} from "../lib/dark-text-partial.mjs";

// Dark Tunnel VLESS split-blob text only opens partially (sealed
// EncryptedConfig tail), as the bot already delivers it. The gateway
// must accept that narrow partial shape for dark schemes and keep
// rejecting every other partial text result.
const document=()=>({
  app:{package:"net.darktunnel.app",version_name:"1.0.26",version_code:32},
  variant:"vless-split-blob",
  outer:{type:"VLESS",name:"synthetic"},
  inner:{sections:{V2RayConfig:{EncryptedConfig:{status:"partial",tail_bytes:812}}}},
  decryptionStatus:{complete:false,unresolvedFields:1,
    sealedFields:["inner.sections.V2RayConfig.EncryptedConfig"]},
});
const response=()=>{
  const structuredJson=document();
  return {status:"success",kind:"text",isPartial:true,
    warnings:["ENCRYPTED_FIELDS_PENDING"],structuredJson,
    rawText:JSON.stringify(structuredJson,null,2)};
};
const payload={text:"darktunnel://c3ludGhldGlj"};

test("gateway accepts the narrow Dark Tunnel partial text result",()=>{
  assert.equal(allowsDarkTextPartial("text",payload,response()),true);
  for(const scheme of ["dark://","dt://","dtunnel://","DarkTunnel://"])
    assert.equal(allowsDarkTextPartial("text",{text:scheme+"eA=="},response()),true);
});

test("gateway still rejects other partial text shapes",()=>{
  const edits=[
    x=>{x.warnings=[];},
    x=>{x.warnings.push("OTHER_FAILURE");},
    x=>{x.structuredJson.decryptionStatus.complete=true;},
    x=>{x.structuredJson.decryptionStatus.unresolvedFields=0;},
    x=>{x.structuredJson.app.package="com.example.other";},
    x=>{x.rawText=x.rawText.slice(0,-10);},
    x=>{x.kind="file";},
    x=>{x.isPartial=false;},
  ];
  for(const edit of edits){
    const result=response();edit(result);
    assert.equal(allowsDarkTextPartial("text",payload,result),false);
  }
  // Same partial document under a non-dark scheme stays rejected.
  assert.equal(allowsDarkTextPartial("text",{text:"tls://c3ludGhldGlj"},response()),false);
  assert.equal(allowsDarkTextPartial("file",payload,response()),false);
});
