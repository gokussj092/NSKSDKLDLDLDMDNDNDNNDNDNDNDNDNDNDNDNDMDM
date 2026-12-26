import test from "node:test";
import assert from "node:assert/strict";
import {
  parseSshTunnelReference, isSshTunnelReference,
  claimSshTunnelReference, approvedUrl,
} from "../lib/c35-provider.mjs";

const token="A".repeat(43), key="B".repeat(43);
const link=`https://vpn.playsmarty.uk/c/${token}#${key}`;

test("ssh tunnel cloud reference shapes",()=>{
  assert.deepEqual(parseSshTunnelReference(link),{token,key});
  assert.deepEqual(parseSshTunnelReference(`sshtunnel-cloud://${token}#${key}`),{token,key});
  assert.equal(isSshTunnelReference(`https://vpn.playsmarty.uk/c/${token}`),false);
  assert.equal(isSshTunnelReference(`https://vpn.playsmarty.uk.evil.example/c/${token}#${key}`),false);
  assert.equal(isSshTunnelReference(`sshtunnel-cloud://${token.slice(1)}#${key}`),false);
});

test("approved urls are the exact claim endpoints",()=>{
  for(const action of ["claim","complete","cancel"])
    assert.equal(approvedUrl(`https://vpn.playsmarty.uk/api/config/${action}`,"sshtunnel").pathname,
      `/api/config/${action}`);
  assert.throws(()=>approvedUrl("https://vpn.playsmarty.uk/api/config/publish","sshtunnel"));
  assert.throws(()=>approvedUrl(`https://vpn.playsmarty.uk/api/config/claim?token=${token}`,"sshtunnel"));
});

test("claim reserves, complete/cancel settle exactly once each",async()=>{
  const calls=[];
  const payload=Buffer.concat([Buffer.from("SSHT"),Buffer.alloc(1080)]);
  const download=async({url,body})=>{
    const action=url.split("/").at(-1);
    calls.push([action,JSON.parse(body.toString())]);
    if(action==="claim")
      return Buffer.from(JSON.stringify({payload:payload.toString("base64"),
        claim_id:"C".repeat(43),lease_seconds:120}));
    return Buffer.from(JSON.stringify({status:"consumed"}));
  };
  const claimed=await claimSshTunnelReference(link,{download});
  assert.equal(claimed.key,key);
  assert.equal(claimed.bytes.subarray(0,4).toString(),"SSHT");
  await claimed.complete();
  assert.deepEqual(calls.map(c=>c[0]),["claim","complete"]);
  assert.deepEqual(calls[0][1],{token});
  assert.deepEqual(calls[1][1],{token,claim_id:"C".repeat(43)});
});

test("device-bound claim cancels and reports unsupported",async()=>{
  const calls=[];
  const download=async({url})=>{
    const action=url.split("/").at(-1);calls.push(action);
    if(action==="claim")
      return Buffer.from(JSON.stringify({claim_id:"C".repeat(43),
        hardware_auth_version:1,payload:""}));
    return Buffer.from(JSON.stringify({status:"cancelled"}));
  };
  await assert.rejects(claimSshTunnelReference(link,{download}),
    error=>error.code==="UNSUPPORTED_VARIANT");
  assert.deepEqual(calls,["claim","cancel"]);
});
