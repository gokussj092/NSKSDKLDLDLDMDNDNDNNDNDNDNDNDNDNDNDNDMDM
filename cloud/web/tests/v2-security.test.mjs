import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {generateKeyPairSync,randomBytes,sign as ecSign,createHash} from "node:crypto";
import {transportRequest,classifyHpkeFailure} from "../lib/v2-transport.mjs";
import {v2Settings,legacyApiRetired} from "../lib/v2-config.mjs";
import {integrityNonce,proofMessage,verifyProof} from "../lib/v2-proof.mjs";
import {sign,requireSession} from "../lib/c3-session.mjs";
import {checkIntegrityVerdict} from "../lib/c3-integrity.mjs";
import {decodeRequest} from "../lib/c3-gateway.mjs";
import {proxy} from "../proxy.js";
class Redis {
  values=new Map();counts=new Map();
  async set(k,v,{NX}={}){if(NX&&this.values.has(k))return null;this.values.set(k,v);return "OK";}
  async get(k){return this.values.get(k)??null;}
  async getDel(k){const v=await this.get(k);this.values.delete(k);return v;}
  async incr(k){const n=(this.counts.get(k)||0)+1;this.counts.set(k,n);return n;}
  async expire(){return 1;} async eval(script,opts){if(script.includes("spdecode:throttle:v1"))return this.incr(opts.keys[0]);return 1;} async zRem(){return 1;}
}
const certificate="a1".repeat(32),rsa=generateKeyPairSync("rsa",{modulusLength:2048});
const env={CLOUD_API_ENABLED:"true",CLOUD_WORKER_TOKEN:"w".repeat(48),CLOUD_SESSION_SIGNING_KEY:"s".repeat(48),
  CLOUD_REDIS_URL:"redis://redis:6379",CLOUD_TRUST_PROXY:"true",CLOUD_GOOGLE_PLAY_PACKAGE:"com.ghostdeveloper.spdecode",
  CLOUD_GOOGLE_SERVICE_ACCOUNT_JSON:JSON.stringify({type:"service_account",client_email:"test@example.invalid",
    private_key:rsa.privateKey.export({format:"pem",type:"pkcs8"})}),CLOUD_PLAY_CERT_SHA256:certificate,
  CLOUD_KEY_ATTESTATION_REQUIRED:"false",CLOUD_ACTION_INTEGRITY_REQUIRED:"false",
  CLOUD_V2_REQUIRE_STRONG_INTEGRITY:"true",CLOUD_INTEGRITY_MIN_DEVICE_SDK:"33",
  CLOUD_MIN_ANDROID_VERSION_CODE:"33",WORKER_INTERNAL_URL:"http://decoder-worker:8787"};
const pair=()=>generateKeyPairSync("ec",{namedCurve:"prime256v1"});
const encoded=p=>p.publicKey.export({type:"spki",format:"der"}).toString("base64url");
const verdict=nonce=>({tokenPayloadExternal:{
  requestDetails:{nonce,requestPackageName:env.CLOUD_GOOGLE_PLAY_PACKAGE,timestampMillis:String(Date.now())},
  appIntegrity:{appRecognitionVerdict:"PLAY_RECOGNIZED",packageName:env.CLOUD_GOOGLE_PLAY_PACKAGE,
    certificateSha256Digest:[Buffer.from(certificate,"hex").toString("base64url")],versionCode:"33"},
  deviceIntegrity:{deviceAttributes:{sdkVersion:35},recentDeviceActivity:{deviceActivityLevel:"LEVEL_1"},deviceRecognitionVerdict:["MEETS_DEVICE_INTEGRITY","MEETS_STRONG_INTEGRITY"]},
  accountDetails:{appLicensingVerdict:"LICENSED"},
  environmentDetails:{playProtectVerdict:"NO_ISSUES",appAccessRiskVerdict:{appsDetected:["KNOWN_INSTALLED"]}},
}});
function request(op,body,key,bearer="",extra={}) {
  const bytes=typeof body==="string"?body:JSON.stringify(body);
  const timestamp=String(Math.floor(Date.now()/1000)),nonce=randomBytes(24).toString("base64url");
  const proof=ecSign("sha256",Buffer.from(proofMessage(op,"1.1.22",timestamp,nonce,bearer,Buffer.from(bytes))),key.privateKey).toString("base64url");
  return new Request("https://api.example.test/api/v2/transport",{method:"POST",headers:{
    "content-type":"application/json","x-real-ip":"203.0.113.7","x-sp-operation":String(op),
    "x-spdecode-app-version":"1.1.22","x-sp-timestamp":timestamp,"x-sp-nonce":nonce,"x-sp-proof":proof,
    ...(bearer?{authorization:"Bearer "+bearer}:{}),...extra},body:bytes});
}
function fixture(changes={}) {
  const redis=new Redis(),key=pair(),options={env:{...env,...changes},storeProvider:async()=>redis,playPolicyLoader:async()=>({integrityRequired:true}),devicePolicyLoader:async()=>({revision:0})};
  return {redis,key,options,call:(op,body,token="",headers={})=>transportRequest(request(op,body,key,token,headers),options)};
}
async function authorize(f) {
  const challenge=await (await f.call(1,{publicKey:encoded(f.key)})).json();
  const nonce=integrityNonce(challenge.nonce,challenge.challengeId,encoded(f.key));
  f.options.decodeIntegrity=async()=>verdict(nonce);
  const result=await f.call(2,{challengeId:challenge.challengeId,integrityToken:"T".repeat(100)});
  assert.equal(result.status,201);
  return {token:(await result.json()).accessToken,challenge,nonce};
}
test("HPKE diagnostics never echo secrets or arbitrary exception messages",()=>{
  assert.equal(classifyHpkeFailure(new Error("HPKE_UNKNOWN_KEY")),"CLIENT_PIN_MISMATCH");
  assert.equal(classifyHpkeFailure(new Error("HPKE_UNCONFIGURED")),"KEYRING_CONFIGURATION");
  assert.equal(classifyHpkeFailure(new Error("HPKE_INVALID")),"INVALID_ENVELOPE");
  assert.equal(classifyHpkeFailure(new Error("INPUT_TOO_LARGE")),"WIRE_TOO_LARGE");
  assert.equal(classifyHpkeFailure(new Error("bearer=secret url=private")),"OTHER");
  assert.equal(classifyHpkeFailure(null),"OTHER");
});
test("V2 fails closed on missing signer, invalid version/epoch and beta-only Google setup",()=>{
  assert(v2Settings(env).configured);
  for(const change of [{CLOUD_PLAY_CERT_SHA256:""},{CLOUD_PLAY_CERT_SHA256:"bad"},{CLOUD_MIN_ANDROID_VERSION_CODE:"32"},
    {CLOUD_MIN_ANDROID_VERSION_CODE:"NaN"},{CLOUD_V2_SESSION_EPOCH:"x\n"},
    {CLOUD_GOOGLE_SERVICE_ACCOUNT_JSON:"",CLOUD_BETA_ADMISSION_ENABLED:"true"}])
    assert.equal(v2Settings({...env,...change}).configured,false);
  assert(v2Settings({...env,CLOUD_REQUIRE_LICENSED:"false"}).requireLicensed);
  assert(v2Settings(env).requireStrong);
});
test("shared Android/server vector signs exact Unicode bytes using DER ECDSA",()=>{
  const v=JSON.parse(readFileSync(new URL("../../../android/app/src/androidTest/assets/v2-proof-vector.json",import.meta.url)));
  const bytes=Buffer.from(v.body),message=proofMessage(v.operation,v.version,v.timestamp,v.nonce,v.bearer,bytes);
  assert.equal(createHash("sha256").update(message).digest("hex"),v.messageSha256);
  const req=new Request("https://example.test/api/v2/transport",{headers:{"x-sp-timestamp":v.timestamp,
    "x-sp-nonce":v.nonce,"x-sp-proof":v.signature,"x-spdecode-app-version":v.version}});
  assert.equal(verifyProof(req,v.operation,bytes,v.bearer,v.publicKey,Number(v.timestamp)*1000),v.nonce);
});
test("V1 routes remain available; explicit retirement closes them without closing probes",()=>{
  for(const path of ["/api/v1","/api/v1/session","/api/v1/session/qa","/api/v1/decode/file",
    "/api/v1/server-vpn/catalog","/api/v1/unknown-alias"]){
    assert.equal(legacyApiRetired(path,{}),false);
    assert(legacyApiRetired(path,{CLOUD_LEGACY_API_ENABLED:"false"}));
    assert.equal(legacyApiRetired(path,{CLOUD_LEGACY_API_ENABLED:"true"}),false);
  }
  for(const path of ["/api/v1/health","/api/v1/ready","/api/admin/login","/api/v2/transport"])
    assert.equal(legacyApiRetired(path,{}),false);
});
test("attestation enforces package, signer, version, licensing, device and optional risk; clock age does not reject",()=>{
  const cfg={...v2Settings(env),nonce:"nonce"};
  assert(checkIntegrityVerdict(verdict("nonce"),cfg));
  for(const mutate of [
    v=>v.requestDetails.nonce="other",v=>v.requestDetails.requestPackageName="com.other",
    v=>v.appIntegrity.packageName="com.other",v=>v.appIntegrity.appRecognitionVerdict="UNRECOGNIZED_VERSION",
    v=>v.appIntegrity.certificateSha256Digest=[],v=>v.appIntegrity.certificateSha256Digest=["b".repeat(43)],
    v=>v.appIntegrity.versionCode="32",v=>delete v.appIntegrity.versionCode,v=>v.appIntegrity.versionCode="33junk",
    v=>v.accountDetails.appLicensingVerdict="UNLICENSED",
    v=>v.deviceIntegrity.deviceRecognitionVerdict=["MEETS_DEVICE_INTEGRITY"],
    v=>v.deviceIntegrity.deviceAttributes.sdkVersion=32,
    v=>v.deviceIntegrity.recentDeviceActivity.deviceActivityLevel="LEVEL_4"]){
    const value=verdict("nonce");mutate(value.tokenPayloadExternal);assert.equal(checkIntegrityVerdict(value,cfg),false);
  }
  for(const field of ["requireAccessRisk","requirePlayProtect"]){
    const value=verdict("nonce");delete value.tokenPayloadExternal.environmentDetails;
    assert.equal(checkIntegrityVerdict(value,{...cfg,[field]:true}),false);
  }
  // A wrong phone clock must not reject: the single-use challenge nonce
  // binds the token, so old/future Google timestamps still verify.
  for(const delta of [-86400000,86400000]){
    const aged=verdict("nonce");
    aged.tokenPayloadExternal.requestDetails.timestampMillis=String(Date.now()+delta);
    assert(checkIntegrityVerdict(aged,cfg));
  }
  const value=verdict("nonce");value.tokenPayloadExternal.environmentDetails.appAccessRiskVerdict.appsDetected=["UNKNOWN_CONTROLLING"];
  assert.equal(checkIntegrityVerdict(value,{...cfg,requireAccessRisk:true}),false);
});
test("V2 accepts actual 1.1.29 SESSION metadata without trusting it for Play identity",async()=>{
  for(const installer of [null,"com.android.vending"]) {
    const f=fixture();
    const challengeResponse=await f.call(1,{publicKey:encoded(f.key)});
    assert.equal(challengeResponse.status,201);
    const challenge=await challengeResponse.json();
    f.options.decodeIntegrity=async()=>verdict(
      integrityNonce(challenge.nonce,challenge.challengeId,encoded(f.key)));
    // Android 1.1.29 (build 44) shipped these advisory extras even though
    // the server formerly accepted only challengeId + integrityToken.
    const body={challengeId:challenge.challengeId,integrityToken:"T".repeat(100),
      versionName:"1.1.29",versionCode:44};
    if(installer)body.installerPackage=installer;
    const issued=await f.call(2,body);
    assert.equal(issued.status,201,JSON.stringify(await issued.clone().json()));
    const token=(await issued.json()).accessToken;
    const claims=JSON.parse(Buffer.from(token.split(".")[0],"base64url").toString("utf-8"));
    assert.equal(claims.versionCode,33); // verified Play, NOT caller's 44
    assert.equal(claims.playIntegrityVerified,true);
    assert.equal(claims.certificates[0],certificate);
    assert.equal(claims.installerPackage,undefined);
    assert.equal(claims.versionName,undefined);
  }
});

test("V2 session metadata compatibility rejects unexpected fields and malicious values",async()=>{
  const attempts=[
    {versionName:"1.1.29",versionCode:44,role:"admin"},
    {versionName:"1.1.29",versionCode:"44"},
    {versionName:"1.1.29"},
    {versionCode:44},
    {installerPackage:"../com.android.vending"},
    {installerPackage:42},
    {versionName:"bad",versionCode:44},
  ];
  for(const extra of attempts){
    const f=fixture();
    const challenge=await(await f.call(1,{publicKey:encoded(f.key)})).json();
    f.options.decodeIntegrity=async()=>verdict(integrityNonce(
      challenge.nonce,challenge.challengeId,encoded(f.key)));
    const reply=await f.call(2,{challengeId:challenge.challengeId,
      integrityToken:"T".repeat(100),...extra});
    assert.equal(reply.status,400,JSON.stringify(extra));
    assert.equal((await reply.json()).error.code,"INVALID_REQUEST");
  }
});

test("challenge binds key and token but not IP; replay fails",async()=>{
  const f=fixture(),{challenge}=await authorize(f);
  assert.equal((await f.call(2,{challengeId:challenge.challengeId,integrityToken:"T".repeat(100)})).status,401);
  for(const change of ["key","token"]){
    const g=fixture(),c=await(await g.call(1,{publicKey:encoded(g.key)})).json();
    g.options.decodeIntegrity=async()=>verdict(change==="token"?c.nonce:integrityNonce(c.nonce,c.challengeId,encoded(g.key)));
    const req=request(2,{challengeId:c.challengeId,integrityToken:"T".repeat(100)},change==="key"?pair():g.key);
    assert.equal((await transportRequest(req,g.options)).status,403);
    assert.equal((await g.call(2,{challengeId:c.challengeId,integrityToken:"T".repeat(100)})).status,401);
  }
  // Free-internet VPN / CGNAT rotation: a different address on the session
  // request than on the challenge must still be admitted.
  const g=fixture(),c=await(await g.call(1,{publicKey:encoded(g.key)})).json();
  g.options.decodeIntegrity=async()=>verdict(integrityNonce(c.nonce,c.challengeId,encoded(g.key)));
  const rotated=request(2,{challengeId:c.challengeId,integrityToken:"T".repeat(100)},g.key,"",
    {"x-real-ip":"203.0.113.8"});
  assert.equal((await transportRequest(rotated,g.options)).status,201);
});
test("valid proof reaches handler; concurrent replay and changed operation fail",async()=>{
  const f=fixture(),{token}=await authorize(f);let calls=0;
  f.options.dispatch=async(op,req)=>{calls++;assert.equal(op,5);assert.deepEqual(await req.json(),{format:"hc",dataBase64:"YWJj"});
    assert.equal((await requireSession(f.redis,req,v2Settings(env))).aud,"spdecode-android-v2");return Response.json({ok:true});};
  const req=request(5,{format:"hc",dataBase64:"YWJj"},f.key,token);
  const statuses=await Promise.all([req.clone(),req.clone()].map(r=>transportRequest(r,f.options).then(x=>x.status)));
  assert.deepEqual(statuses.sort(),[200,401]);assert.equal(calls,1);
  const changed=request(5,{},f.key,token);changed.headers.set("x-sp-operation","6");
  assert.equal((await transportRequest(changed,f.options)).status,401);
});
test("stolen token without key, body/version/timestamp tampering and invalid DER fail",async()=>{
  const f=fixture(),{token}=await authorize(f);f.options.dispatch=()=>{throw Error("unexpected handler");};
  assert.equal((await transportRequest(request(10,{},pair(),token),f.options)).status,401);
  for(const [name,value] of [["x-sp-timestamp",String(Math.floor(Date.now()/1000)-40)],
    ["x-sp-timestamp",String(Math.floor(Date.now()/1000)+40)],["x-spdecode-app-version","1.1.23"],
    ["x-sp-proof","A".repeat(96)],["x-sp-nonce","A".repeat(32)]])
    assert.equal((await f.call(10,{},token,{[name]:value})).status,401);
  const valid=request(10,'{"knownVersion":1}',f.key,token);
  assert.equal((await transportRequest(new Request(valid.url,{method:"POST",headers:valid.headers,body:'{"knownVersion":2}'}),f.options)).status,401);
  assert.equal((await f.call(10,{},"",{"x-sp-internal-verified":"true"})).status,401);
});
test("V1/QA tokens cannot downgrade V2; epoch, release, signer and Redis revocation are live",async()=>{
  const f=fixture(),{token}=await authorize(f);f.options.dispatch=async()=>Response.json({ok:true});
  const now=Math.floor(Date.now()/1000);
  const legacy=sign({iss:"spdecode-cloud",aud:"spdecode-android-v1",scope:"decode",iat:now,exp:now+300,
    jti:"00000000-0000-0000-0000-000000000000",channel:"qa"},env.CLOUD_SESSION_SIGNING_KEY);
  assert.equal((await f.call(5,{},legacy)).status,401);
  for(const change of [{CLOUD_V2_SESSION_EPOCH:"2"},{CLOUD_MIN_ANDROID_VERSION_CODE:"34"},{CLOUD_PLAY_CERT_SHA256:"b2".repeat(32)}]){
    f.options.env={...env,...change};assert.equal((await f.call(10,{},token)).status,401);
  }
  f.options.env=env;
  for(const key of f.redis.values.keys())if(key.startsWith("spc2:session:"))f.redis.values.delete(key);
  assert.equal((await f.call(10,{},token)).status,401);
});
test("bootstrap validates key, proof, fixed operation, encoding and query before dispatch",async()=>{
  const f=fixture();
  for(const op of ["3","01","/api/v1/decode/file"])assert.equal((await f.call(op,{})).status,400);
   // Feedback operation 18 is valid but requires an authenticated V2 session.
   assert.equal((await f.call(18,{})).status,401);
  assert.equal((await f.call(1,{publicKey:encoded(pair())})).status,400);
  assert.equal((await f.call(1,{publicKey:encoded(f.key),extra:true})).status,400);
  assert.equal((await f.call(1,{publicKey:encoded(f.key)},"",{"content-encoding":"gzip"})).status,400);
  const q=request(1,{publicKey:encoded(f.key)},f.key);
  assert.equal((await transportRequest(new Request(q.url+"?route=decode/file",q),f.options)).status,400);
});
test("oversized bootstrap bodies, Google outage and Redis outage fail closed",async()=>{
  const f=fixture();assert.equal((await f.call(1,'{"publicKey":"'+"x".repeat(5000)+'"}')).status,413);
  const {challenge}=await authorize(f),c=await(await f.call(1,{publicKey:encoded(f.key)})).json();
  f.options.decodeIntegrity=async()=>{throw Error("Google offline");};
  assert.equal((await f.call(2,{challengeId:c.challengeId,integrityToken:"T".repeat(100)})).status,503);
  f.options.storeProvider=async()=>{throw Error("Redis offline");};
  assert.equal((await f.call(2,{challengeId:challenge.challengeId,integrityToken:"T".repeat(100)})).status,503);
});
test("metadata and expensive operation rate budgets remain independent",async()=>{
  const f=fixture(),{token}=await authorize(f);f.options.dispatch=async()=>Response.json({ok:true});
  for(let i=0;i<11;i++)assert.equal((await f.call(11,{id:"x"},token)).status,200);
  for(let i=0;i<30;i++)assert.equal((await f.call(i%2?5:6,{},token)).status,200);
  // Catalog reads have their own generous ceiling and do not spend the
  // decoder budget (2026-12-21 relaxation), so op 12 still succeeds.
  assert.equal((await f.call(12,{},token)).status,200);
});
test("catalog reads, telemetry, upload frames and APK analysis do not exhaust decode budgets",async()=>{
  const f=fixture(),{token}=await authorize(f);
  f.options.dispatch=async()=>Response.json({ok:true});
  // More than the historical 10/min quota, without any actual decoding.
  for(const op of [13,14,15,17,19,20,24,25,29,30]){
    for(let i=0;i<16;i++)
      assert.equal((await f.call(op,{knownVersion:1},token)).status,200,`metadata op=${op} item=${i}`);
  }
  for(const op of [22,27]){
    for(let i=0;i<16;i++)
      assert.equal((await f.call(op,{},token)).status,200,`upload op=${op} item=${i}`);
  }
  for(const op of [21,23,26,28]){
    for(let i=0;i<2;i++)
      assert.equal((await f.call(op,{},token)).status,200,`analysis op=${op} item=${i}`);
  }
  assert.equal([...f.redis.counts.keys()].filter(k=>k.startsWith("spsec:decode:v2:")).length,0);
  assert.equal((await f.call(5,{format:"hc",dataBase64:"YWJj"},token)).status,200);
  assert.equal([...f.redis.counts.entries()].find(([k])=>k.startsWith("spsec:decode:v2:key-day:"))?.[1],1);
});
test("V2 reaches real decoder only after proof and preserves existing worker validation",async()=>{
  Object.assign(process.env,env);const f=fixture(),{token}=await authorize(f);let calls=0;
  f.options.dispatch=(op,req)=>decodeRequest(req,"file",{storeProvider:async()=>f.redis,
    fetchImpl:async()=>{calls++;return Response.json({status:"success",rawText:'{"ok":true}',isPartial:false});}});
  const response=await f.call(5,{format:"hc",dataBase64:"YWJj"},token);
  assert.equal(response.status,200);assert.equal(calls,1);assert.equal((await response.json()).rawText,'{"ok":true}');
});


 test("notification operation requires bound authentication and is metadata only",async()=>{
  const f=fixture();assert.equal((await f.call(17,{})).status,401);
  const {token}=await authorize(f);
  f.options.dispatch=async(op,req)=>{assert.equal(op,17);return Response.json({notices:[]});};
  assert.equal((await f.call(17,{},token)).status,200);
 });

test("temporary V2 Telegram mode requires hardware app identity and revokes beta sessions when Play resumes",async()=>{
  const f=fixture({CLOUD_KEY_ATTESTATION_REQUIRED:"true",
    CLOUD_KEY_ATTESTATION_TOKEN:"k".repeat(48),
    CLOUD_GOOGLE_CLOUD_PROJECT_NUMBER:"78511444369",
    CLOUD_ACTION_INTEGRITY_REQUIRED:"true"});
  f.options.playPolicyLoader=async()=>({integrityRequired:false,betaUntil:new Date(Date.now()+3600000).toISOString()});
  let decoded=0,verified=0;
  f.options.decodeIntegrity=async()=>{decoded++;throw Error("Google should not be requested in hardware-only beta");};
  f.options.verifyHardware=async(chain,_challenge,key,options)=>{
    verified++;
    assert.equal(options.playIntegrityRequired,false);
    assert.equal(chain.length,2);
    return {valid:true,publicKey:key,level:"tee",versionCode:35};
  };
  const c=await (await f.call(1,{publicKey:encoded(f.key)})).json();
  assert.equal(c.integrityRequired,false);
  assert.equal(c.keyAttestationRequired,true);
  const session=await f.call(2,{
    challengeId:c.challengeId,integrityToken:"",
    publicKey:encoded(f.key),certificateChain:["YQ==","Yg=="]
  });
  assert.equal(session.status,201);
  assert.equal(decoded,0);
  assert.equal(verified,1);
  const body=await session.json();
  assert.equal(body.actionIntegrityRequired,false);
  const claims=JSON.parse(Buffer.from(body.accessToken.split(".")[0],"base64url").toString());
  assert.equal(claims.playIntegrityVerified,false);
  assert.equal(claims.versionCode,35);
  assert.deepEqual(claims.certificates,[certificate]);
  f.options.dispatch=async(_op,request)=>{
    assert.equal((await request.json()).knownVersion,1);
    return Response.json({status:"ok"});
  };
  assert.equal((await f.call(14,{knownVersion:1},body.accessToken)).status,200);
  f.options.playPolicyLoader=async()=>({integrityRequired:true,betaUntil:null});
  assert.equal((await f.call(14,{knownVersion:1},body.accessToken)).status,401);
});
test("V2 beta rejects invalid hardware version, forged Play token and unavailable transport",async()=>{
  const f=fixture({CLOUD_KEY_ATTESTATION_REQUIRED:"true",CLOUD_KEY_ATTESTATION_TOKEN:"k".repeat(48)});
  f.options.playPolicyLoader=async()=>({integrityRequired:false,betaUntil:new Date(Date.now()+3600000).toISOString()});
  f.options.verifyHardware=async(_chain,_challenge,key)=>({valid:true,publicKey:key,level:"tee",versionCode:32});
  const c=await (await f.call(1,{publicKey:encoded(f.key)})).json();
  const bad=await f.call(2,{challengeId:c.challengeId,integrityToken:"",
    publicKey:encoded(f.key),certificateChain:["YQ==","Yg=="]});
  assert.equal(bad.status,403);
  f.options.decodeIntegrity=async()=>null;
  const second=await(await f.call(1,{publicKey:encoded(f.key)})).json();
  assert.equal((await f.call(2,{challengeId:second.challengeId,integrityToken:"T".repeat(100),
    publicKey:encoded(f.key),certificateChain:["YQ==","Yg=="]})).status,403);
  f.options.availabilityPolicyLoader=async()=>({enabled:false,revision:1});
  assert.equal((await f.call(1,{publicKey:encoded(f.key)})).status,410);
  f.options.availabilityPolicyLoader=async()=>{throw Error("policy storage offline");};
  assert.equal((await f.call(1,{publicKey:encoded(f.key)})).status,503);
});

test('RASP is bound by exact PoP bytes, stripped before worker, observes legacy and revokes only affected session',async()=>{
  const f=fixture({CLOUD_RASP_MODE:'enforce',CLOUD_RASP_MIN_VERSION_CODE:'35'});
  const baseAuthorize=async()=>{
    const c=await(await f.call(1,{publicKey:encoded(f.key)})).json();
    f.options.decodeIntegrity=async()=>{const v=verdict(integrityNonce(c.nonce,c.challengeId,encoded(f.key)));
      v.tokenPayloadExternal.appIntegrity.versionCode='35';return v;};
    const res=await f.call(2,{challengeId:c.challengeId,integrityToken:'T'.repeat(100)});
    assert.equal(res.status,201);const body=await res.json();assert.equal(body.raspEnforce,true);return body.accessToken;
  };
  const token=await baseAuthorize();let calls=0;
  f.options.dispatch=async(_op,req)=>{calls++;assert.deepEqual(await req.json(),{text:'fixture'});return Response.json({ok:true});};
  const report={v:1,signals:0,evaluated:15,elapsedUs:100};
  assert.equal((await f.call(6,{text:'fixture',_rasp:report},token)).status,200);
  const signed=request(6,{text:'fixture',_rasp:report},f.key,token);
  const changed=JSON.stringify({text:'fixture',_rasp:{...report,signals:4}});
  assert.equal((await transportRequest(new Request(signed.url,{method:'POST',headers:signed.headers,body:changed}),f.options)).status,401);
  const other=await baseAuthorize();
  assert.equal((await f.call(6,{text:'fixture',_rasp:{...report,signals:4}},token)).status,403);
  assert.equal((await f.call(6,{text:'fixture',_rasp:report},token)).status,401);
  assert.equal((await f.call(6,{text:'fixture',_rasp:report},other)).status,200);
  assert.equal(calls,2);
  // Turning supplemental RASP off cannot rescue a revoked session, but allows
  // an independently authenticated one to continue despite reported evidence.
  f.options.env={...f.options.env,CLOUD_RASP_MODE:'off'};
  assert.equal((await f.call(6,{text:'fixture',_rasp:{...report,signals:4}},other)).status,200);
  assert.equal((await f.call(6,{text:'fixture',_rasp:report},token)).status,401);
});
test('a forged clean RASP report cannot bypass independent Play, proof or version policy',async()=>{
  const f=fixture({CLOUD_RASP_MODE:'off'}),{token}=await authorize(f);
  f.options.dispatch=async()=>Response.json({ok:true});
  const body={text:'fixture',_rasp:{v:1,signals:0,evaluated:15,elapsedUs:1}};
  assert.equal((await transportRequest(request(6,body,pair(),token),f.options)).status,401);
  f.options.env={...f.options.env,CLOUD_MIN_ANDROID_VERSION_CODE:'34'};
  assert.equal((await f.call(6,body,token)).status,401);
});

test('HPKE-only RASP admission authenticates encrypted reports and rejects wire replay/tamper',async()=>{
  const {CipherSuite,DhkemX25519HkdfSha256,HkdfSha256,Aes256Gcm}=await import('@hpke/core');
  const {createDecipheriv}=await import('node:crypto');
  const suite=new CipherSuite({kem:new DhkemX25519HkdfSha256(),kdf:new HkdfSha256(),aead:new Aes256Gcm()});
  const receiver=generateKeyPairSync('x25519'),pub=receiver.publicKey.export({format:'jwk'}).x;
  const raw=Buffer.from(pub,'base64url'),kid=createHash('sha256').update(raw).digest().subarray(0,8);
  const f=fixture({CLOUD_V2_HPKE_ENABLED:'true',CLOUD_V2_HPKE_ONLY:'true',
    CLOUD_V2_HPKE_KEYRING:JSON.stringify([{publicKey:pub,privateKey:receiver.privateKey.export({format:'jwk'}).d}]),
    CLOUD_RASP_MODE:'enforce',CLOUD_RASP_MIN_VERSION_CODE:'35'});
  let last;
  async function call(op,body,bearer='',attachment=null){
    const recipientPublicKey=await suite.kem.importKey('raw',raw,true);
    const sender=await suite.createSenderContext({recipientPublicKey,info:Buffer.from('SPDECODE-V2-HPKE-TRANSPORT-1')});
    const json=Buffer.from(JSON.stringify(body)),pt=Buffer.alloc(4+json.length+(attachment?.length||0));
    pt.writeUInt32BE(json.length);json.copy(pt,4);
    if(attachment)attachment.copy(pt,4+json.length);
    const h=Buffer.alloc(71);h.write('SPH2');h[4]=1;h.writeUInt16BE(32,5);h.writeUInt16BE(1,7);h.writeUInt16BE(2,9);
    kid.copy(h,11);randomBytes(16).copy(h,19);Buffer.from(sender.enc).copy(h,35);h.writeUInt32BE(pt.length+16,67);
    const wire=Buffer.concat([h,Buffer.from(await sender.seal(pt,Buffer.concat([h,Buffer.from([op])])))]);
    const req=request(op,body,f.key,bearer),headers=new Headers(req.headers);
    headers.set('content-type','application/octet-stream');
    headers.set('x-sp-proof',ecSign('sha256',Buffer.from(proofMessage(op,'1.1.22',headers.get('x-sp-timestamp'),
      headers.get('x-sp-nonce'),bearer,wire)),f.key.privateKey).toString('base64url'));
    last=new Request(req.url,{method:'POST',headers,body:wire});
    const res=await transportRequest(last.clone(),f.options),bytes=Buffer.from(await res.arrayBuffer());
    assert.equal(bytes.toString('ascii',0,4),'SPR2');
    const material=Buffer.from(await sender.export(Buffer.from('SPDECODE-V2-HPKE-RESPONSE-KEY-NONCE-1'),44));
    const decipher=createDecipheriv('aes-256-gcm',material.subarray(0,32),material.subarray(32));
    decipher.setAAD(Buffer.concat([Buffer.from('SPDECODE-V2-HPKE-RESPONSE-AAD-1'),createHash('sha256').update(wire).digest(),bytes.subarray(0,27)]));
    decipher.setAuthTag(bytes.subarray(-16));
    const reply=JSON.parse(Buffer.concat([decipher.update(bytes.subarray(27,-16)),decipher.final()]));material.fill(0);
    return {status:res.status,body:reply};
  }
  const c=await call(1,{publicKey:encoded(f.key)});assert.equal(c.status,201);
  f.options.decodeIntegrity=async()=>{const v=verdict(integrityNonce(c.body.nonce,c.body.challengeId,encoded(f.key)));
    v.tokenPayloadExternal.appIntegrity.versionCode='35';return v;};
  // Exercise actual 1.1.29 Android encrypted admission. These signed
  // advisory fields were rejected as INVALID_REQUEST before the fix.
  const session=await call(2,{challengeId:c.body.challengeId,
    integrityToken:'T'.repeat(100),versionName:'1.1.29',versionCode:44,
    installerPackage:'com.android.vending'});
  assert.equal(session.status,201);const token=session.body.accessToken;
  let dispatches=0;f.options.dispatch=async(_op,req)=>{dispatches++;assert.deepEqual(await req.json(),{text:'fixture'});return Response.json({ok:true});};
  const body={text:'fixture',_rasp:{v:1,signals:0,evaluated:15,elapsedUs:111}};
  assert.equal((await call(6,body,token)).status,200);
  assert.equal((await transportRequest(last.clone(),f.options)).status,400);
  const tampered=Buffer.from(await last.clone().arrayBuffer());tampered[tampered.length-17]^=1;
  assert.equal((await transportRequest(new Request(last.url,{method:'POST',headers:last.headers,body:tampered}),f.options)).status,400);
  assert.equal(dispatches,1);
  // Production regressions: Android sends optional streak and Play tester
  // metadata for Hex Custom Cloud; only the V1 route strips those fields.
  // The transport must deliver the exact authenticated JSON, minus RASP.
  f.options.dispatch=async(op,req)=>{
    const payload=await req.json();
    if(op===7){
      assert.deepEqual(payload,{provider:'hexcustom',reference:'HexCustom-AbCd1234Ef',
        consent:true,decode:true,accountToken:'synthetic-account-token-1234567890',
        installerPackage:'com.android.vending',versionName:'1.1.29',versionCode:44});
    }else if(op===10){
      assert.deepEqual(payload,{knownVersion:13,catalogKey:encoded(f.key)});
    }else if(op===12){
      assert.deepEqual(payload,{id:'24clan-vpn-green',consent:true});
    }else if(op===5){
      assert.equal(payload.format,'hexcm');
      assert.deepEqual(Buffer.from(payload.dataBase64,'base64'),Buffer.from('HXS3-synthetic'));
      assert.equal(Object.keys(payload).sort().join(','),'dataBase64,format');
    }else{
      assert.fail('unexpected production V2 operation: '+op);
    }
    dispatches++;
    return Response.json({status:'success',rawText:'{"synthetic":true}',isPartial:false});
  };
  const clean={v:1,signals:0,evaluated:15,elapsedUs:111};
  const cloud=await call(7,{provider:'hexcustom',reference:'HexCustom-AbCd1234Ef',
    consent:true,decode:true,accountToken:'synthetic-account-token-1234567890',
    installerPackage:'com.android.vending',versionName:'1.1.29',versionCode:44,
    _rasp:clean},token);
  assert.equal(cloud.status,200);
  assert.equal(cloud.body.status,'success');
  const catalog=await call(10,{knownVersion:13,catalogKey:encoded(f.key),_rasp:clean},token);
  assert.equal(catalog.status,200);
  assert.equal(catalog.body.status,'success');
  const vpn=await call(12,{id:'24clan-vpn-green',consent:true,_rasp:clean},token);
  assert.equal(vpn.status,200);
  const hexFile=await call(5,{format:'hexcm',_rasp:clean},token,Buffer.from('HXS3-synthetic'));
  assert.equal(hexFile.status,200);
  assert.equal(dispatches,5);
  // Enforcement revokes the signed session. Test it last, never before
  // the subsequent production Cloud and catalog requests.
  assert.equal((await call(6,{...body,_rasp:{...body._rasp,signals:4}},token)).status,403);
  assert.equal(dispatches,5);
});

test('compatible Play observation survives Google outage while hardware remains mandatory',async()=>{
  const {compatiblePlayDefaults}=await import('../lib/v2-play-policy.mjs');
  const f=fixture({CLOUD_KEY_ATTESTATION_REQUIRED:'true',CLOUD_KEY_ATTESTATION_TOKEN:'k'.repeat(48)});
  f.options.playPolicyLoader=async()=>({...compatiblePlayDefaults(),integrityRequired:false,integrityRequested:true});
  f.options.decodeIntegrity=async()=>{throw Error('Google unavailable');};
  f.options.verifyHardware=async(_chain,_challenge,key)=>({valid:true,publicKey:key,level:'tee',versionCode:35});
  const c=await(await f.call(1,{publicKey:encoded(f.key)},'',{'x-spdecode-transport':'2'})).json();
  const result=await f.call(2,{challengeId:c.challengeId,integrityToken:'T'.repeat(100),publicKey:encoded(f.key),certificateChain:['YQ==','Yg==']});
  assert.equal(result.status,201);const session=await result.json();assert.equal(session.expiresIn,1800);
  assert.equal(session.actionIntegrityRequired,false);
  f.options.devicePolicyLoader=async()=>({revision:1});f.options.verifyHardware=async()=>null;
  const next=await(await f.call(1,{publicKey:encoded(f.key)})).json();
  assert.equal((await f.call(2,{challengeId:next.challengeId,integrityToken:'',publicKey:encoded(f.key),certificateChain:['YQ==','Yg==']})).status,403);
});

test('inline action performs one operation POST, binds exact body and bearer, and rejects replay with a fresh proof',async()=>{
  const {inlineActionHash}=await import('../lib/action-integrity.mjs');
  const {sha256}=await import('../lib/v2-proof.mjs');
  const f=fixture({CLOUD_ACTION_INTEGRITY_REQUIRED:'true',CLOUD_GOOGLE_CLOUD_PROJECT_NUMBER:'123456789012'});
  const {token}=await authorize(f),body={format:'hc',dataBase64:'YWJj'};
  const id='i2.'+randomBytes(24).toString('base64url'),hash=inlineActionHash(token,5,sha256(JSON.stringify(body)),id);
  f.options.decodeIntegrity=async()=>{const v=verdict('');v.tokenPayloadExternal.requestDetails.requestHash=hash;return v;};
  let dispatches=0,requests=0;f.options.dispatch=async()=>{dispatches++;return Response.json({ok:true});};
  const headers={'x-sp-action-challenge':id,'x-sp-action-integrity':'T'.repeat(100)};
  const call=async(...args)=>{requests++;return f.call(...args);};
  assert.equal((await call(5,body,token,headers)).status,200);assert.equal(requests,1);assert.equal(dispatches,1);
  assert.equal((await call(5,body,token,headers)).status,403);assert.equal(dispatches,1);
  const different='i2.'+randomBytes(24).toString('base64url');
  assert.equal((await call(5,{...body,dataBase64:'YWJk'},token,{...headers,'x-sp-action-challenge':different})).status,403);
  assert.notEqual(hash,inlineActionHash(token+'x',5,sha256(JSON.stringify(body)),id));
  assert.notEqual(hash,inlineActionHash(token,6,sha256(JSON.stringify(body)),id));
  assert.equal(dispatches,1);
});

test('basic integrity, licensing and missing optional SDK can be configured independently',()=>{
  const v=verdict('nonce'),cfg={...v2Settings(env),nonce:'nonce',deviceIntegrity:'basic',requireStrong:false,requireLicensed:false,minimumDeviceSdk:24,requireSdk:false};
  v.tokenPayloadExternal.deviceIntegrity.deviceRecognitionVerdict=['MEETS_BASIC_INTEGRITY'];
  delete v.tokenPayloadExternal.deviceIntegrity.deviceAttributes;
  v.tokenPayloadExternal.accountDetails.appLicensingVerdict='UNLICENSED';
  assert(checkIntegrityVerdict(v,cfg));
  assert.equal(checkIntegrityVerdict(v,{...cfg,requireSdk:true}),false);
  assert.equal(checkIntegrityVerdict(v,{...cfg,requireLicensed:true}),false);
  assert.equal(checkIntegrityVerdict(v,{...cfg,deviceIntegrity:'device'}),false);
});

test('wrong phone clock does not reject a correctly signed proof; replay still fails',async()=>{
  const f=fixture();
  const body=JSON.stringify({publicKey:encoded(f.key)});
  // Signed one day in the past: signature is valid, only the clock is wrong.
  const timestamp=String(Math.floor(Date.now()/1000)-86400);
  const nonce=randomBytes(24).toString("base64url");
  const proof=ecSign("sha256",Buffer.from(proofMessage(1,"1.1.22",timestamp,nonce,"",Buffer.from(body))),f.key.privateKey).toString("base64url");
  const req=new Request("https://api.example.test/api/v2/transport",{method:"POST",headers:{
    "content-type":"application/json","x-real-ip":"203.0.113.7","x-sp-operation":"1",
    "x-spdecode-app-version":"1.1.22","x-sp-timestamp":timestamp,"x-sp-nonce":nonce,"x-sp-proof":proof},body});
  assert.equal((await transportRequest(req.clone(),f.options)).status,201);
  // The exact same signed request replayed is still rejected by nonce.
  assert.equal((await transportRequest(req.clone(),f.options)).status,400);
});

test('hardware attestation failure is admitted with a valid Play token (root/ROM/revoked cert exception)',async()=>{
  const {compatiblePlayDefaults}=await import('../lib/v2-play-policy.mjs');
  const f=fixture({CLOUD_KEY_ATTESTATION_REQUIRED:'true',CLOUD_KEY_ATTESTATION_TOKEN:'k'.repeat(48)});
  f.options.playPolicyLoader=async()=>({...compatiblePlayDefaults(),integrityRequired:false,integrityRequested:true});
  // Hardware chain rejected (root / modified ROM / revoked certificate).
  f.options.verifyHardware=async()=>null;
  const c=await(await f.call(1,{publicKey:encoded(f.key)},'',{'x-spdecode-transport':'2'})).json();
  assert.equal(c.keyAttestationRequired,true);
  f.options.decodeIntegrity=async()=>{
    const v=verdict(integrityNonce(c.nonce,c.challengeId,encoded(f.key)));
    // Rooted/modified device: no device-integrity labels at all.
    v.tokenPayloadExternal.deviceIntegrity.deviceRecognitionVerdict=[];
    v.tokenPayloadExternal.accountDetails.appLicensingVerdict='UNLICENSED';
    return v;
  };
  // Session arrives from a rotated VPN/CGNAT address as well.
  const sessionReq=request(2,{challengeId:c.challengeId,integrityToken:'T'.repeat(100),
    publicKey:encoded(f.key),certificateChain:['YQ==','Yg==']},f.key,'',{'x-real-ip':'198.51.100.9'});
  const result=await transportRequest(sessionReq,f.options);
  assert.equal(result.status,201,JSON.stringify(await result.clone().json()));
  const session=await result.json();
  const claims=JSON.parse(Buffer.from(session.accessToken.split('.')[0],'base64url').toString());
  assert.equal(claims.hardware,false);
  assert.equal(claims.hardwareFallback,'play-integrity');
  assert.equal(claims.playIntegrityVerified,true);
  assert.equal(claims.versionCode,33); // from Google's verdict
  assert.deepEqual(claims.certificates,[certificate]);
  // The fallback session stays valid on later operations.
  f.options.dispatch=async()=>Response.json({ok:true});
  assert.equal((await f.call(14,{knownVersion:1},session.accessToken)).status,200);
});

test('hardware failure without a valid Play token still rejects; revoked key is never rescued',async()=>{
  const {compatiblePlayDefaults}=await import('../lib/v2-play-policy.mjs');
  for(const mode of ['no-token','forged-token','revoked']){
    const f=fixture({CLOUD_KEY_ATTESTATION_REQUIRED:'true',CLOUD_KEY_ATTESTATION_TOKEN:'k'.repeat(48)});
    f.options.playPolicyLoader=async()=>({...compatiblePlayDefaults(),integrityRequired:false,integrityRequested:true});
    f.options.verifyHardware=async()=>null;
    if(mode==='revoked')
      f.redis.values.set('spsec:revoked:'+createHash('sha256').update(encoded(f.key)).digest('hex'),'1');
    const c=await(await f.call(1,{publicKey:encoded(f.key)})).json();
    f.options.decodeIntegrity=async()=>mode==='forged-token'?null:
      verdict(integrityNonce(c.nonce,c.challengeId,encoded(f.key)));
    const result=await f.call(2,{challengeId:c.challengeId,
      integrityToken:mode==='no-token'?'':'T'.repeat(100),
      publicKey:encoded(f.key),certificateChain:['YQ==','Yg==']});
    assert.equal(result.status,403,mode);
    assert.equal((await result.json()).error.code,'ATTESTATION_REJECTED',mode);
  }
});
