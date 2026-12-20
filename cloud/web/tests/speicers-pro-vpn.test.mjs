import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import {EventEmitter} from "node:events";
import {generateKeyPairSync,createHash,sign} from "node:crypto";
import {SPEICERS_MANIFEST_URL,speicersParseManifest,
  speicersVerifyFile,speicersPackBundle} from "../lib/speicers-protocol.mjs";
import {downloadVpnCatalog,providerIds} from "../lib/server-vpn-provider.mjs";

const {publicKey,privateKey}=generateKeyPairSync("rsa",{modulusLength:2048});
const PUB_DER=publicKey.export({format:"der",type:"spki"}).toString("base64");
const FILE=Buffer.from("SPCF1\nsynthetic-file-bytes");
const SHA=createHash("sha256").update(FILE).digest("hex");
function signedManifest(overrides={}){
  const payload={v:1,app:"netfree.mx.store",kind:"server_update",
    origin:"https://gen.spei.click",format:"SPCF1",min_app_code:121,
    version:"8",sha256:SHA,size:FILE.length,count:73,
    url:`https://gen.spei.click/updates/servers/8/${SHA}.png`,
    ...overrides};
  const encoded=Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature=sign("sha256",Buffer.from(encoded,"ascii"),privateKey)
    .toString("base64url");
  return Buffer.from(JSON.stringify({alg:"RS256",payload:encoded,signature}));
}

test("Speicers manifest signature and binding are verified",()=>{
  const manifest=speicersParseManifest(signedManifest(),PUB_DER);
  assert.equal(manifest.version,"8");
  assert.equal(manifest.count,73);
  assert.equal(speicersVerifyFile(manifest,FILE),FILE);
  assert.throws(()=>speicersVerifyFile(manifest,Buffer.from("SPCF1\nx")),
    /REMOTE_RESPONSE_INVALID/);
  const tampered=JSON.parse(signedManifest().toString("utf8"));
  tampered.signature=Buffer.alloc(256).toString("base64url");
  assert.throws(()=>speicersParseManifest(
    Buffer.from(JSON.stringify(tampered)),PUB_DER),/REMOTE_RESPONSE_INVALID/);
  for(const bad of [{url:"https://example.invalid/x.png"},
      {min_app_code:123},{version:"08"},{count:-1},{size:3000001},
      {app:"other.app"},{origin:"https://example.invalid"}])
    assert.throws(()=>speicersParseManifest(signedManifest(bad),PUB_DER),
      /REMOTE_RESPONSE_INVALID/);
  const bundle=JSON.parse(speicersPackBundle(signedManifest(),FILE)
    .toString("utf8"));
  assert.equal(bundle.kind,"spdecode-speicers-catalog-v1");
  assert.equal(Buffer.from(bundle.body,"base64").equals(FILE),true);
  assert(providerIds().includes("speicers-pro-vpn"));
});

test("Speicers broker does two pinned GETs and refuses redirects",async t=>{
  const prior=process.env.CLOUD_SERVER_VPN_ENABLED;
  process.env.CLOUD_SERVER_VPN_ENABLED="true";
  t.after(()=>{
    if(prior===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;
    else process.env.CLOUD_SERVER_VPN_ENABLED=prior;
  });
  // The real manifest is signed with the app key; here the synthetic
  // key cannot sign for the broker, so a validly shaped but wrongly
  // signed manifest must be rejected after exactly one pinned GET,
  // and a redirect must be refused without following it.
  let mode="manifest",calls=[];
  t.mock.method(dns,"lookup",async host=>{
    assert.equal(host,"gen.spei.click");
    return [{address:"93.184.216.34",family:4}];
  });
  t.mock.method(https,"request",(url,options,callback)=>{
    calls.push(url.href);
    assert.equal(url.hostname,"gen.spei.click");
    assert.equal(options.rejectUnauthorized,true);
    assert.equal(options.headers["User-Agent"],"Dalvik/2.1.0");
    assert.equal(options.headers["Cache-Control"],"no-cache");
    assert.equal(options.headers.Accept,"application/json");
    const request=new EventEmitter();request.destroy=()=>{};
    request.end=()=>queueMicrotask(()=>{
      const response=new EventEmitter();response.resume=()=>{};
      response.statusCode=mode==="redirect"?302:200;
      response.headers=mode==="redirect"
        ?{location:"https://other.invalid/servers.json"}:{};
      callback(response);
      if(mode!=="redirect"){
        response.emit("data",signedManifest());response.emit("end");
      }
    });
    return request;
  });
  await assert.rejects(()=>downloadVpnCatalog("speicers-pro-vpn"),
    {code:"REMOTE_RESPONSE_INVALID"});
  assert.deepEqual(calls,[SPEICERS_MANIFEST_URL]);
  mode="redirect";calls=[];
  await assert.rejects(()=>downloadVpnCatalog("speicers-pro-vpn"),
    {code:"REMOTE_NETWORK_DENIED"});
  assert.deepEqual(calls,[SPEICERS_MANIFEST_URL]);
  await assert.rejects(()=>downloadVpnCatalog("speicers-pro-vpn","users"),
    {code:"UNSUPPORTED_FORMAT"});
});
