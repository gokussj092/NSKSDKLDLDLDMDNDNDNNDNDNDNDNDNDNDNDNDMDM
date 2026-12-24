import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPairSync, createHash } from "node:crypto";
import { settings } from "../lib/c3-config.mjs";
import { checkIntegrityVerdict, verifyPlayToken } from "../lib/c3-integrity.mjs";
import { createChallenge, issueSession, requireSession, verifySignature } from "../lib/c3-session.mjs";
import { decodeRequest, sessionRequest, challengeRequest, readinessRequest, capabilitiesRequest, failure, npvsIdentityRequest } from "../lib/c3-gateway.mjs";
import { safeErrorCode, classifyWorkerOutcome } from "../lib/c6-ops-store.mjs";
import { recordAutomaticIncident } from "../lib/c9-diagnostics.mjs";

class FakeRedis {
  constructor(){this.values=new Map();this.counters=new Map();this.slots=new Map();}
  async set(k,v,{NX}={}){if(NX&&this.values.has(k))return null;this.values.set(k,v);return "OK";}
  async get(k){return this.values.get(k)??null;}
  async getDel(k){const v=await this.get(k);this.values.delete(k);return v;}
  async incr(k){const v=(this.counters.get(k)||0)+1;this.counters.set(k,v);return v;}
  async expire(){return 1;}
  async eval(script,{keys,arguments:args}){
    if(script.includes("spdecode:throttle:v1"))return this.incr(keys[0]);
    const k=keys[0],map=this.slots.get(k)||new Map();
    for(const [id,time] of map){if(time<=Number(args[2]))map.delete(id);}
    if(map.size>=Number(args[1]))return 0;
    map.set(args[0],Number(args[3]));this.slots.set(k,map);return 1;
  }
  async zRem(k,id){this.slots.get(k)?.delete(id);return 1;}
  async ping(){return "PONG";}
}
const pair=generateKeyPairSync("rsa",{modulusLength:2048});
const account={type:"service_account",client_email:"fake-integration-test@example.invalid",private_key:pair.privateKey.export({type:"pkcs8",format:"pem"})};
const env={
  CLOUD_API_ENABLED:"true",CLOUD_WORKER_TOKEN:"c".repeat(48),CLOUD_SESSION_SIGNING_KEY:"s".repeat(48),
  CLOUD_REDIS_URL:"redis://redis:6379",CLOUD_TRUST_PROXY:"true",
  CLOUD_GOOGLE_PLAY_PACKAGE:"com.ghostdeveloper.spdecode",
  CLOUD_GOOGLE_SERVICE_ACCOUNT_JSON:JSON.stringify(account),
  WORKER_INTERNAL_URL:"http://decoder-worker:8787",
};
const req=(body,token,ip="203.0.113.20",promptVersion=null)=>new Request("https://spdecode.example.test/api/v1/decode/file",{
  method:"POST",headers:{"Content-Type":"application/json","X-Real-IP":ip,...(token?{Authorization:"Bearer "+token}:{}),
    ...(promptVersion!==null?{"X-SPDecode-Credential-Prompts":promptVersion}:{})},
  body:JSON.stringify(body),
});
test("C3 must fail closed when any required server configuration is missing",()=>{
  assert.equal(settings({}).configured,false);
  assert.equal(settings({...env,CLOUD_WORKER_TOKEN:"short"}).configured,false);
  assert.equal(settings({...env,CLOUD_GOOGLE_SERVICE_ACCOUNT_JSON:"invalid"}).configured,false);
  assert.equal(settings({...env,CLOUD_TRUST_PROXY:"false"}).configured,false);
});
Object.assign(process.env,env);
const cfg=settings();
test('compatible artifacts are opt-in, version gated and preserve successful decoding when disabled',async()=>{
  const redis=new FakeRedis(),{issued}=await authorized(redis);
  const base={format:'hc',dataBase64:'YWJj'};
  const option={profile:'original-app-open-v1',language:'es'};
  const make=(payload,v='1.1.21',protocol='1')=>{
    const r=req(payload,issued.accessToken);r.headers.set('x-spdecode-app-version',v);
    r.headers.set('x-spdecode-compatible-export',protocol);return r;
  };
  let calls=0,last;
  const options={storeProvider:async()=>redis,
    exportPolicyProvider:async()=>({enabled:true,minimumAppVersion:'1.1.21'}),
    fetchImpl:async(url,opts)=>{
      calls++;last=JSON.parse(opts.body);
      return Response.json({status:'success',rawText:'{"connection":"preserved"}',
        structuredJson:{connection:'preserved'},isPartial:false,warnings:[],compatibleExport:{status:'ready'}});
    }};
  const old=await decodeRequest(make(base,'1.1.20',''),'file',options);
  assert.equal(old.status,200);assert.equal((await old.json()).compatibleExport,undefined);
  const unsupported=await decodeRequest(make({...base,compatibleExport:option},'1.1.20'),'file',options);
  assert.equal(unsupported.status,426);assert.equal(calls,1);
  const ready=await decodeRequest(make({...base,compatibleExport:option}),'file',options);
  assert.equal((await ready.json()).compatibleExport.status,'ready');assert.deepEqual(last.compatibleExport,option);
  for(const [policy,code] of [[{enabled:false,minimumAppVersion:'1.1.21'},'EXPORT_DISABLED'],
    [{enabled:true,minimumAppVersion:'1.1.22'},'EXPORT_CLIENT_UPDATE_REQUIRED']]){
    const response=await decodeRequest(make({...base,compatibleExport:option}),'file',{
      ...options,exportPolicyProvider:async()=>policy});
    assert.equal(response.status,200);const body=await response.json();
    assert.equal(body.rawText,'{"connection":"preserved"}');assert.equal(body.compatibleExport.code,code);
    assert.equal(last.compatibleExport,undefined);
  }
  const before=calls;
  for(const bad of [{profile:'unknown'},{...option,password:'must-not-be-stored'},null]){
    assert.equal((await decodeRequest(make({...base,compatibleExport:bad}),'file',options)).status,400);
  }
  assert.equal(calls,before);
  const degraded=await decodeRequest(make({...base,compatibleExport:option}),'file',{
    ...options,exportPolicyProvider:async()=>{throw Error('corrupt policy');}});
  assert.equal(degraded.status,200);
  const body=await degraded.json();
  assert.equal(body.compatibleExport.code,'EXPORT_POLICY_UNAVAILABLE');
  assert.equal(body.rawText,'{"connection":"preserved"}');
  assert.equal(last.compatibleExport,undefined);
});
test('HA export requires the additive target capability while retaining a successful decode',async()=>{
 const redis=new FakeRedis(),{issued}=await authorized(redis);
 const payload={format:'hat',dataBase64:'YWJj',compatibleExport:{profile:'original-app-open-v1'}};
 let forwarded;
 const options={storeProvider:async()=>redis,
  exportPolicyProvider:async()=>({enabled:true,minimumAppVersion:'1.1.21'}),
  fetchImpl:async(_url,opts)=>{forwarded=JSON.parse(opts.body);return Response.json({status:'success',
   rawText:'{"profile":{"preserved":true}}',structuredJson:{profile:{preserved:true}},isPartial:false,warnings:[],
   ...(forwarded.compatibleExport?{compatibleExport:{status:'ready'}}:{})});}};
 const make=hat=>{const r=req(payload,issued.accessToken);r.headers.set('x-spdecode-app-version','1.1.24');
  r.headers.set('x-spdecode-compatible-export','1');if(hat)r.headers.set('x-spdecode-compatible-export-hat','1');return r;};
 const old=await decodeRequest(make(false),'file',options);assert.equal(old.status,200);
 const oldBody=await old.json();assert.equal(oldBody.compatibleExport.code,'EXPORT_CLIENT_UPDATE_REQUIRED');
 assert.deepEqual(oldBody.structuredJson,{profile:{preserved:true}});assert.equal(forwarded.compatibleExport,undefined);
 const current=await decodeRequest(make(true),'file',options);assert.equal(current.status,200);
 assert.equal((await current.json()).compatibleExport.status,'ready');assert.deepEqual(forwarded.compatibleExport,payload.compatibleExport);
});
test("NPV key generation requires session and consent, returns matching fresh keys without persistence",async()=>{
  const redis=new FakeRedis();const {issued}=await authorized(redis);
  const identity=()=>{
    const pair=generateKeyPairSync("ec",{namedCurve:"prime256v1"});
    const jwk=pair.publicKey.export({format:"jwk"});
    const publicKey=Buffer.concat([Buffer.from([2+(Buffer.from(jwk.y,"base64url")[31]&1)]),Buffer.from(jwk.x,"base64url")]);
    return {schema:"spdecode.npvs.recipient.v1",kind:"keypair",source:"generated",curve:"P-256",
      privateKey:pair.privateKey.export({format:"der",type:"pkcs8"}).toString("base64url"),
      publicKey:publicKey.toString("base64url"),fingerprint:createHash("sha256").update(publicKey).digest("hex")};
  };
  let calls=0;const fetchImpl=async(url,opts)=>{
    calls++;assert.equal(url,"http://decoder-worker:8787/internal/v1/npvs/identity");
    assert.equal(opts.headers["X-SP-Worker-Token"],cfg.workerToken);
    assert.deepEqual(JSON.parse(opts.body),{consent:true});return Response.json({identity:identity()});
  };
  const options={storeProvider:async()=>redis,fetchImpl};
  assert.equal((await npvsIdentityRequest(req({consent:true}),options)).status,401);
  assert.equal((await npvsIdentityRequest(req({},issued.accessToken),options)).status,400);
  assert.equal(calls,0);
  const first=await npvsIdentityRequest(req({consent:true},issued.accessToken),options);
  assert.equal(first.status,201);assert.match(first.headers.get("cache-control"),/no-store/);
  const second=await npvsIdentityRequest(req({consent:true},issued.accessToken),options);
  const a=(await first.json()).identity,b=(await second.json()).identity;
  assert.notEqual(a.publicKey,b.publicKey);
  assert(!JSON.stringify([...redis.values]).includes(a.privateKey));
  const invalid=identity();invalid.publicKey=identity().publicKey;
  const bad=await npvsIdentityRequest(req({consent:true},issued.accessToken),{...options,fetchImpl:async()=>Response.json({identity:invalid})});
  assert.equal(bad.status,503);assert(!JSON.stringify(await bad.json()).includes(invalid.privateKey));
});
test("C3 is enabled only with all server-side security controls configured",()=>{
  assert.equal(cfg.configured,true);
  assert.equal(cfg.packageName,"com.ghostdeveloper.spdecode");
});
const baseVerdict=(nonce,delta=0)=>({tokenPayloadExternal:{
  requestDetails:{requestPackageName:cfg.packageName,nonce,timestampMillis:String(Date.now()+delta)},
  appIntegrity:{packageName:cfg.packageName,appRecognitionVerdict:"PLAY_RECOGNIZED"},
  deviceIntegrity:{deviceRecognitionVerdict:["MEETS_DEVICE_INTEGRITY"]},
  accountDetails:{appLicensingVerdict:"LICENSED"},
}});
test("Play Integrity rejects wrong nonce, package, forged app or missing license; clock age does not reject",()=>{
  const good=baseVerdict("good");
  assert.equal(checkIntegrityVerdict(good,{nonce:"good",packageName:cfg.packageName}),true);
  assert.equal(checkIntegrityVerdict(good,{nonce:"wrong",packageName:cfg.packageName}),false);
  // Wrong phone clock: token age is not an admission requirement; the
  // single-use challenge nonce binds it.
  assert.equal(checkIntegrityVerdict(baseVerdict("good",-86400000),{nonce:"good",packageName:cfg.packageName}),true);
  assert.equal(checkIntegrityVerdict(good,{nonce:"good",packageName:"com.other.app"}),false);
  assert.equal(checkIntegrityVerdict({...good,tokenPayloadExternal:{...good.tokenPayloadExternal,appIntegrity:{appRecognitionVerdict:"UNRECOGNIZED_VERSION"}}},{nonce:"good",packageName:cfg.packageName}),false);
  assert.equal(checkIntegrityVerdict(good,{nonce:"good",packageName:cfg.packageName,requireStrong:true}),false);
  assert.equal(checkIntegrityVerdict({...good,tokenPayloadExternal:{...good.tokenPayloadExternal,accountDetails:{appLicensingVerdict:"UNLICENSED"}}},{nonce:"good",packageName:cfg.packageName}),false);
});
test("Play binding compares decoded bytes across base64 alphabets and padding",()=>{
  // SHA-256-sized value whose base64url form contains both "-" and "_";
  // Google echoes it in the standard alphabet with "=" padding.
  const expected="YfQMlKDuMQwXza_kooxMIHFkBXESzN3-QOt-mg8G2ag";
  const echoed="YfQMlKDuMQwXza/kooxMIHFkBXESzN3+QOt+mg8G2ag=";
  const unpaddedStandard=echoed.replace(/=$/,"");
  const paddedUrl=expected+"=";
  for(const nonce of [expected,echoed,unpaddedStandard,paddedUrl])
    assert.equal(checkIntegrityVerdict(baseVerdict(nonce),{nonce:expected,packageName:cfg.packageName}),true,nonce);
  // The standard-integrity requestHash gets the same canonical comparison.
  const hashVerdict=value=>{const v=baseVerdict(undefined);
    v.tokenPayloadExternal.requestDetails={requestPackageName:cfg.packageName,requestHash:value,
      timestampMillis:String(Date.now())};return v;};
  for(const requestHash of [expected,echoed,unpaddedStandard,paddedUrl])
    assert.equal(checkIntegrityVerdict(hashVerdict(requestHash),{requestHash:expected,packageName:cfg.packageName}),true,requestHash);
  // Different bytes, mixed alphabets, wrong padding, non-zero trailing
  // bits and whitespace must still fail closed.
  for(const nonce of ["YfQMlKDuMQwXza_kooxMIHFkBXESzN3-QOt-mg8G2ah",
      "YfQMlKDuMQwXza/kooxMIHFkBXESzN3-QOt-mg8G2ag=",
      expected+"==",expected.slice(0,-1)+"h",echoed+" ",echoed.slice(0,-2)+"==","",null,42])
    assert.equal(checkIntegrityVerdict(baseVerdict(nonce),{nonce:expected,packageName:cfg.packageName}),false,String(nonce));
  assert.equal(checkIntegrityVerdict(hashVerdict(echoed.slice(0,-2)+"h="),
    {requestHash:expected,packageName:cfg.packageName}),false);
  // Certificate digests accept either alphabet/padding, bytes must match.
  const digest=Buffer.from("a1".repeat(32),"hex");
  for(const encoded of [digest.toString("base64url"),digest.toString("base64"),
      digest.toString("base64").replace(/=$/,""),digest.toString("base64url")+"="]){
    const v=baseVerdict(expected);
    v.tokenPayloadExternal.appIntegrity.certificateSha256Digest=[encoded];
    assert.equal(checkIntegrityVerdict(v,{nonce:expected,packageName:cfg.packageName,
      certificateDigests:["a1".repeat(32)]}),true,encoded);
  }
  const wrong=baseVerdict(expected);
  wrong.tokenPayloadExternal.appIntegrity.certificateSha256Digest=[Buffer.from("b2".repeat(32),"hex").toString("base64")];
  assert.equal(checkIntegrityVerdict(wrong,{nonce:expected,packageName:cfg.packageName,
    certificateDigests:["a1".repeat(32)]}),false);
});
test("Google Play Integrity fetch uses fixed OAuth and Google API destinations",async()=>{
  let calls=0;
  const fetchImpl=async (url,options)=>{
    calls++;
    if(calls===1){
      assert.equal(url,"https://oauth2.googleapis.com/token");
      assert.match(options.body,/assertion=/);
      return {ok:true,json:async()=>({token_type:"Bearer",access_token:"test-oauth-access"})};
    }
    assert.equal(url,"https://playintegrity.googleapis.com/v1/com.ghostdeveloper.spdecode:decodeIntegrityToken");
    assert.equal(options.headers.Authorization,"Bearer test-oauth-access");
    return {ok:true,json:async()=>baseVerdict("nonce-token")};
  };
  assert.equal(await verifyPlayToken("T".repeat(100),"nonce-token",cfg,{fetchImpl}),true);
  assert.equal(calls,2);
});
async function authorized(redis,ip="203.0.113.20"){
  const challenge=await createChallenge(redis,req({}),);
  // createChallenge requires request and Redis. The explicit IP value is
  // passed on each subsequent request for consistent challenge binding.
  const created=await createChallenge(redis,req({},null,ip));
  const issued=await issueSession(redis,req({},null,ip),{challengeId:created.challengeId,integrityToken:"T".repeat(100)},cfg,async()=>true);
  assert.ok(issued.accessToken,JSON.stringify(issued));
  return {created,issued};
}
test("challenge is single-use; short-lived signed tokens reject tampering and stale clocks",async()=>{
  const redis=new FakeRedis();
  const challenge=await createChallenge(redis,req({}));
  assert.equal(challenge.nonce.length>=40,true);
  const issued=await issueSession(redis,req({}),{challengeId:challenge.challengeId,integrityToken:"x".repeat(100)},cfg,async()=>true);
  assert.equal(issued.tokenType,"Bearer");
  const claims=verifySignature(issued.accessToken,cfg.signingKey);
  assert.ok(claims);
  assert.equal(verifySignature(issued.accessToken+"bad",cfg.signingKey),null);
  assert.equal(verifySignature(issued.accessToken,cfg.signingKey,claims.exp+1),null);
  const second=await issueSession(redis,req({}),{challengeId:challenge.challengeId,integrityToken:"x".repeat(100)},cfg,async()=>true);
  assert.equal(second.error,"EXPIRED_CHALLENGE");
  assert.equal(await requireSession(redis,req({},issued.accessToken),cfg).then(x=>x?.jti),claims.jti);
});
test("private worker remains accessible only after admission; response is not truncated",async()=>{
  const redis=new FakeRedis();
  const {issued}=await authorized(redis);
  let workerCalls=0;
  const source={format:"tls",dataBase64:Buffer.from("synthetic").toString("base64")};
  const fetchImpl=async (url,opts)=>{
    workerCalls++;
    assert.equal(url,"http://decoder-worker:8787/internal/v1/decode/file");
    assert.equal(opts.headers["X-SP-Worker-Token"],cfg.workerToken);
    return {status:200,text:async()=>JSON.stringify({status:"success",rawText:"line one\nline two\n",structuredJson:null,isPartial:false,warnings:[]})};
  };
  const noToken=await decodeRequest(req(source), "file",{storeProvider:async()=>redis,fetchImpl});
  assert.equal(noToken.status,401);
  const ok=await decodeRequest(req(source,issued.accessToken),"file",{storeProvider:async()=>redis,fetchImpl});
  assert.equal(ok.status,200);assert.equal((await ok.json()).rawText,"line one\nline two\n");
  assert.equal(workerCalls,1);
  const invalid=await decodeRequest(req({format:"../tls",dataBase64:"dGVzdA=="},issued.accessToken),"file",{storeProvider:async()=>redis,fetchImpl});
  assert.equal(invalid.status,400);
  assert.equal(workerCalls,1);
});
test("file size, invalid JSON and cross-format credentials fail before the worker",async()=>{
  const redis=new FakeRedis();const {issued}=await authorized(redis,"203.0.113.21");
  const common={storeProvider:async()=>redis,fetchImpl:async()=>{throw Error("worker must not be called");}};
  const bad=await decodeRequest(req({format:"tls",dataBase64:"aGVs bG8="},issued.accessToken,"203.0.113.21"),"file",common);
  assert.equal(bad.status,400);
  const creds=await decodeRequest(req({format:"tls",dataBase64:"YWJj",credentials:{password:"bad"}},issued.accessToken,"203.0.113.21"),"file",common);
  assert.equal(creds.status,400);
  const badtype=new Request("https://spdecode.example.test/api/v1/decode/file",{method:"POST",headers:{Authorization:"Bearer "+issued.accessToken,"Content-Type":"text/plain","X-Real-IP":"203.0.113.21"},body:"x"});
  const type=await decodeRequest(badtype,"file",common);assert.equal(type.status,400);
});
test("Cloud file credential allowlist follows validated format metadata, never client claims",async()=>{
  const redis=new FakeRedis(),ip="203.0.113.39";
  const {issued}=await authorized(redis,ip);
  let workerCalls=0;
  const fetchImpl=async(url,options)=>{
    workerCalls++;
    const body=JSON.parse(options.body);
    assert.equal(body.format,"ua");
    assert.deepEqual(body.credentials,{password:"test-only"});
    return {status:200,text:async()=>JSON.stringify({
      status:"success",structuredJson:{profile:"test"},rawText:'{"profile":"test"}',
      isPartial:false,warnings:[],
    })};
  };
  const args={storeProvider:async()=>redis,fetchImpl};
  const base={dataBase64:"YWJj"};
  const allowed=await decodeRequest(req({...base,format:"ua",
    credentials:{password:"test-only"}},issued.accessToken,ip),"file",args);
  assert.equal(allowed.status,200);assert.equal(workerCalls,1);
  for(const source of [
    {...base,format:"awg",credentials:{password:"not-allowed"}},
    {...base,format:"ua",credentials:{hwid:"not-allowed"}},
    {...base,format:"tls",credentials:{password:"not-allowed"}},
    {...base,format:"unknownfuture",credentials:{password:"not-allowed"}},
  ]){
    const response=await decodeRequest(req(source,issued.accessToken,ip),"file",args);
    assert.equal(response.status,400);
  }
  assert.equal(workerCalls,1);
});

test("C3 keeps unsupported methods, versions and app-key variants distinct from outages",async()=>{
  for(const code of ["UNSUPPORTED_VERSION","UNSUPPORTED_METHOD","UNSUPPORTED_VARIANT"]){
    const response=failure(code,422);
    assert.equal(response.status,422);
    const body=await response.json();
    assert.equal(body.error.code,code);
    assert.notEqual(body.error.message,"Servicio temporalmente no disponible.");
    assert.equal(safeErrorCode(code),code);
    assert.equal(classifyWorkerOutcome("failed",{kind:"file",format:"npvs",errorCode:code}),"warning");
    assert.equal(await recordAutomaticIncident(null,"failed",{kind:"file",format:"npvs",errorCode:code}),null);
  }
  for(const code of ["PRIVATE_KEY_REQUIRED","NPVS_PROTECTION_UNSUPPORTED","NPVS_APPKEY_AUTH_FAILED"]){
    assert.equal((await failure(code,422).json()).error.code,code);
    assert.equal(await recordAutomaticIncident(null,"failed",{kind:"file",format:"npvs",errorCode:code}),null);
  }
  assert.equal(classifyWorkerOutcome("failed",{kind:"file",format:"npvs",errorCode:"INVALID_INPUT"}),"ignored");
  assert.equal(await recordAutomaticIncident(null,"failed",{kind:"file",format:"npvs",errorCode:"INVALID_INPUT"}),null);
  assert.equal(classifyWorkerOutcome("failed",{kind:"file",format:"hc",errorCode:"ENGINE_UNAVAILABLE"}),"failed");
});

test("C3 challenge and session routes can be exercised with injected verifier; replay denied",async()=>{
  const redis=new FakeRedis();
  const options={storeProvider:async()=>redis};
  const challenge=await challengeRequest(req({}),options);
  assert.equal(challenge.status,201);
  const data=await challenge.json();
  const session=await sessionRequest(req({challengeId:data.challengeId,integrityToken:"T".repeat(100)}),{...options,verifyIntegrity:async()=>true});
  assert.equal(session.status,201);
  const bearer=(await session.json()).accessToken;
  const repeat=await sessionRequest(req({challengeId:data.challengeId,integrityToken:"T".repeat(100)}),{...options,verifyIntegrity:async()=>true});
  assert.equal(repeat.status,401);
  assert.ok(bearer);
});
test("readiness is not a false positive when worker is offline",async()=>{
  const redis=new FakeRedis();
  const previous=process.env.CLOUD_PLAY_CERT_SHA256;
  process.env.CLOUD_PLAY_CERT_SHA256="a1".repeat(32);
  const notReady=await readinessRequest({storeProvider:async()=>redis,fetchImpl:async()=>({ok:false})});
  assert.equal(notReady.status,503);
  const ready=await readinessRequest({storeProvider:async()=>redis,fetchImpl:async()=>({ok:true})});
  assert.equal(ready.status,200);
  if(previous===undefined)delete process.env.CLOUD_PLAY_CERT_SHA256;
  else process.env.CLOUD_PLAY_CERT_SHA256=previous;
});
test("capabilities require live private worker metadata, never invented certification",async()=>{
  const cap=await capabilitiesRequest({fetchImpl:async()=>({ok:true,json:async()=>({
    fileRoutes:Array.from({length:240},(_,i)=>"format"+i),
    exporterCertified:false,textDecodingEnabled:true,nurCatalogEnabled:true,
  })})});
  assert.equal(cap.status,200);
  const data=await cap.json();
  assert.equal(data.enabledFormats.length,240);
  assert.equal(data.fileDecoderCatalog.exporterVersionsCertified,0);
  assert.equal(data.cloudImportsEnabled,false);
});

test("Tunneltweak accepts password credentials only after admission and rejects HWID",async()=>{
 const redis=new FakeRedis();const {issued}=await authorized(redis,"203.0.113.22");let calls=0;
 const fetchImpl=async(url,opts)=>{
  calls++;const payload=JSON.parse(opts.body);
  assert.equal(payload.format,"tut");assert.deepEqual(payload.credentials,{password:"test-only"});
  assert.equal(url,"http://decoder-worker:8787/internal/v1/decode/file");
  return {status:200,text:async()=>JSON.stringify({status:"success",structuredJson:{config_version:6},rawText:'{"config_version":6}\n',isPartial:false,warnings:[]})};
 };
 const source={format:"tut",dataBase64:"YWJj",credentials:{password:"test-only"}};
 const ok=await decodeRequest(req(source,issued.accessToken,"203.0.113.22"),"file",{storeProvider:async()=>redis,fetchImpl});
 assert.equal(ok.status,200);assert.equal(calls,1);
 for(const credentials of [{hwid:"test-device"},{password:"test-only",hwid:"test-device"},{password:""},{password:1}]){
  const bad=await decodeRequest(req({...source,credentials},issued.accessToken,"203.0.113.22"),"file",{storeProvider:async()=>redis,fetchImpl});
  assert.equal(bad.status,400);assert.equal(calls,1);
 }
});

test("1FTunnel file credentials pass through the admitted gateway and reject HWID",async()=>{
 const redis=new FakeRedis();const ip="203.0.113.24";const {issued}=await authorized(redis,ip);let calls=0;
 const fetchImpl=async(url,opts)=>{
  calls++;const payload=JSON.parse(opts.body);
  assert.equal(payload.format,"1ftnl");assert.deepEqual(payload.credentials,{password:"test-only"});
  return {status:200,text:async()=>JSON.stringify({status:"success",structuredJson:{config:{name:"synthetic"}},rawText:'{"config":{"name":"synthetic"}}',isPartial:false,warnings:[]})};
 };
 const source={format:"1ftnl",dataBase64:"YWJj",credentials:{password:"test-only"}};
 const ok=await decodeRequest(req(source,issued.accessToken,ip),"file",{storeProvider:async()=>redis,fetchImpl});
 assert.equal(ok.status,200);assert.equal(calls,1);
 const bad=await decodeRequest(req({...source,credentials:{hwid:"not-supported"}},issued.accessToken,ip),"file",{storeProvider:async()=>redis,fetchImpl});
 assert.equal(bad.status,400);assert.equal(calls,1);
});

test("1FTunnel text passwords accept only source-exact prefixes",async()=>{
 const redis=new FakeRedis();const ip="203.0.113.25";const {issued}=await authorized(redis,ip);let calls=0;
 const fetchImpl=async(url,opts)=>{
  calls++;assert.equal(url,"http://decoder-worker:8787/internal/v1/decode/text");
  assert.deepEqual(JSON.parse(opts.body).credentials,{password:"synthetic-password"});
  return {status:200,text:async()=>JSON.stringify({status:"success",structuredJson:{config:{}},rawText:'{"config":{}}',isPartial:false,warnings:[]})};
 };
 for(const prefix of ["1FTnl.","1FT1.","1ftunnel://1FTnl/","1ftunnel://1FT1/"]){
  const body={text:prefix+"cipher",credentials:{password:"synthetic-password"}};
  assert.equal((await decodeRequest(req(body,issued.accessToken,ip),"text",{storeProvider:async()=>redis,fetchImpl})).status,200);
 }
 const bad={text:"1ftnl.cipher",credentials:{password:"synthetic-password"}};
 assert.equal((await decodeRequest(req(bad,issued.accessToken,ip),"text",{storeProvider:async()=>redis,fetchImpl})).status,400);
 assert.equal(calls,4);
});

test("NPVS verified password credentials pass through; HWID is rejected",async()=>{
 const redis=new FakeRedis();const ip="203.0.113.26";const {issued}=await authorized(redis,ip);let calls=0;
 const fetchImpl=async(url,opts)=>{
  calls++;assert.equal(url,"http://decoder-worker:8787/internal/v1/decode/file");
  const payload=JSON.parse(opts.body);assert.equal(payload.format,"npvs");assert.deepEqual(payload.credentials,{password:"synthetic"});
  return {status:200,text:async()=>JSON.stringify({status:"success",structuredJson:{metadata:{},document:{configs:[]}},rawText:'{"document":{"configs":[]}}',isPartial:false,warnings:[]})};
 };
 const body={format:"npvs",dataBase64:"YWJj",credentials:{password:"synthetic"}};
 assert.equal((await decodeRequest(req(body,issued.accessToken,ip),"file",{storeProvider:async()=>redis,fetchImpl})).status,200);
 assert.equal((await decodeRequest(req({...body,credentials:{hwid:"unsupported"}},issued.accessToken,ip),"file",{storeProvider:async()=>redis,fetchImpl})).status,400);
 assert.equal(calls,1);
});

test("NPVS public-key diagnosis is preserved without an automatic incident",async()=>{
 const redis=new FakeRedis();const ip="203.0.113.27";const {issued}=await authorized(redis,ip);let calls=0;
 const fetchImpl=async(url,opts)=>{
  calls++;assert.deepEqual(JSON.parse(opts.body).credentials,{publicKey:"synthetic-public-key"});
  return {status:422,text:async()=>JSON.stringify({error:{code:"PRIVATE_KEY_REQUIRED"}})};
 };
 const body={format:"npvs",dataBase64:"YWJj",credentials:{publicKey:"synthetic-public-key"}};
 const response=await decodeRequest(req(body,issued.accessToken,ip),"file",{storeProvider:async()=>redis,fetchImpl});
 assert.equal(response.status,422);assert.equal((await response.json()).error.code,"PRIVATE_KEY_REQUIRED");assert.equal(calls,1);
 assert.equal(safeErrorCode("PRIVATE_KEY_REQUIRED"),"PRIVATE_KEY_REQUIRED");
 assert.equal(classifyWorkerOutcome("failed",{kind:"file",format:"npvs",errorCode:"PRIVATE_KEY_REQUIRED"}),"ignored");
 assert.equal(await recordAutomaticIncident(redis,"failed",{kind:"file",format:"npvs",errorCode:"PRIVATE_KEY_REQUIRED"}),null);
});

test("legacy APKs receive bounded known errors; negotiated APKs receive PASSWORD_REQUIRED",async()=>{
  const redis=new FakeRedis(), ip="203.0.113.29";
  const {issued}=await authorized(redis,ip);
  let calls=0;
  const fetchImpl=async(url,opts)=>{
    calls++;
    assert.equal(url,"http://decoder-worker:8787/internal/v1/decode/file");
    assert.deepEqual(Object.keys(JSON.parse(opts.body)).sort(),["dataBase64","format"]);
    return {status:422,text:async()=>JSON.stringify({error:{code:"PASSWORD_REQUIRED"}})};
  };
  for(const [format,capability,expected] of [
    ["npvs",null,"NPVS_PROTECTION_UNSUPPORTED"],
    ["npvs","1","PASSWORD_REQUIRED"],
    ["1ftnl",null,"UNSUPPORTED_FORMAT"],
    ["1ftnl","1","PASSWORD_REQUIRED"],
    ["tut",null,"UNSUPPORTED_FORMAT"],
    ["hc",null,"PASSWORD_REQUIRED"],
    ["ua",null,"PASSWORD_REQUIRED"]]){
    const body={format,dataBase64:"YWJj"};
    const result=await decodeRequest(req(body,issued.accessToken,ip,capability),"file",
      {storeProvider:async()=>redis,fetchImpl});
    assert.equal(result.status,422);
    assert.equal((await result.json()).error.code,expected);
  }
  assert.equal(calls,7);
});
test("legacy NPVS without password still receives the complete successful JSON",async()=>{
  const redis=new FakeRedis(),ip="203.0.113.30";
  const {issued}=await authorized(redis,ip);
  const response=await decodeRequest(req({format:"npvs",dataBase64:"YWJj"},issued.accessToken,ip),"file",{
    storeProvider:async()=>redis,
    fetchImpl:async()=>({status:200,text:async()=>JSON.stringify({
      status:"success",rawText:'{"configs":[{"id":1},{"id":2}]}',
      structuredJson:{configs:[{id:1},{id:2}]},isPartial:false,warnings:[]
    })})
  });
  assert.equal(response.status,200);
  const result=await response.json();
  assert.deepEqual(result.structuredJson.configs,[{id:1},{id:2}]);
});

