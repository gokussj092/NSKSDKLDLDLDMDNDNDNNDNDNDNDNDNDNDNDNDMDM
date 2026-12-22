import test from "node:test";
import assert from "node:assert/strict";
import {reserveSlot} from "../lib/c3-store.mjs";
import {workBudget} from "../lib/device-security.mjs";

// No live Redis or user identifiers. These results mirror the atomic Lua
// contract (1 = granted, 0 = this session full, -1 = global workers full).
const slotRedis = result => ({
  eval: async (_script,{keys,arguments:args}) => {
    assert.deepEqual(keys[1],"spsec:active:global");
    assert.equal(args[1],"4");
    assert.equal(args[5],"48");
    return result;
  },
});

test("an available decode slot remains usable",async()=>{
  assert.equal(await reserveSlot(slotRedis(1),"session-a","job-a"),true);
});

test("a session occupying its own slots is rate-limited independently",async()=>{
  assert.equal(await reserveSlot(slotRedis(0),"session-a","job-b"),false);
});

test("other sessions occupying global worker capacity never count as personal rate abuse",async()=>{
  await assert.rejects(reserveSlot(slotRedis(-1),"new-session","job-c"),{
    code:"ENGINE_UNAVAILABLE"
  });
});

test("global work budget exhaustion is a transient service-capacity error",async()=>{
  const seen=[];
  const redis={eval:async (_script,{keys})=>{
    seen.push(keys[0]);
    return keys[0]==="spsec:work:global"?1921:1;
  }};
  await assert.rejects(workBudget(redis,{key:null}),{code:"ENGINE_UNAVAILABLE"});
  assert.deepEqual(seen,["spsec:work:global"]);
});

test("global work budget under capacity accepts anonymous-account devices",async()=>{
  const redis={eval:async()=>1};
  assert.equal(await workBudget(redis,{key:null}),true);
});

import {generateKeyPairSync,sign as cryptoSign} from "node:crypto";
import {acceptBoundProof} from "../lib/bound-auth.mjs";
import {proofMessage} from "../lib/v2-proof.mjs";

test("cached catalog route spends no decoder or global work budget at auth",async()=>{
  const {publicKey,privateKey}=generateKeyPairSync("ec",{namedCurve:"prime256v1"});
  const encoded=publicKey.export({format:"der",type:"spki"}).toString("base64url");
  const claims={jti:"session-catalog",key:encoded};
  const bearer="test-bearer",bytes=Buffer.from('{"id":"x","consent":true}');
  const makeRequest=op=>{
    const ts=String(Math.floor(Date.now()/1000)),nonce="A".repeat(32);
    const sig=cryptoSign("sha256",Buffer.from(proofMessage(op,"1.1.51",ts,nonce,bearer,bytes)),
      privateKey).toString("base64url");
    return new Request("https://example.invalid/",{method:"POST",headers:{
      "x-sp-timestamp":ts,"x-sp-nonce":nonce,"x-sp-proof":sig,
      "x-spdecode-app-version":"1.1.51","x-real-ip":"127.0.0.1"}});
  };
  for(const op of [9,12]){
    const seen=[];
    const redis={set:async()=>"OK",eval:async(_s,{keys})=>{seen.push(keys[0]);return 1;}};
    assert.equal(await acceptBoundProof(redis,makeRequest(op),op,bytes,bearer,claims),claims);
    assert.deepEqual(seen,["spc2:catalog:v2:session-catalog"]);
  }
  // A real decode route still spends session + work budget.
  const seen=[];
  const redis={set:async()=>"OK",eval:async(_s,{keys})=>{seen.push(keys[0]);return 1;}};
  assert.equal(await acceptBoundProof(redis,makeRequest(5),5,bytes,bearer,claims),claims);
  assert.ok(seen.includes("spsec:work:global"));
});
