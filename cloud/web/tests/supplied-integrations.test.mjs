import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import http from "node:http";
import {EventEmitter} from "node:events";
import {readFileSync} from "node:fs";
import {spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests} from "../lib/supplied-integrations.mjs";
import {catalog,iconFor} from "../lib/server-vpn-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {providerIds,providerEnabled,downloadVpnCatalog} from "../lib/server-vpn-provider.mjs";
import {PUBLIC_PROVIDER_IDS} from "../lib/c12-provider-controls.mjs";
import {loadServerVpnResult} from "../lib/server-vpn-gateway.mjs";
import {fetchWorker} from "../lib/c3-gateway.mjs";
import {catalogDefaultEnabled} from "../lib/catalog-provider-policy.mjs";
import {DEFAULT_DTUNNEL_REQUEST_ID} from "../lib/dtunnel-credentials.server.mjs";

function environment(t,extra={}){
 for(const [key,value] of Object.entries({CLOUD_SERVER_VPN_ENABLED:"true",...extra})){
  const old=process.env[key];process.env[key]=value;
  t.after(()=>{if(old===undefined)delete process.env[key];else process.env[key]=old;});
 }
}
function network(t,answer=()=>({body:Buffer.from("synthetic encrypted response")})){
 const calls=[];t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 const request=(url,options,callback)=>{
  const call={url,options};calls.push(call);const req=new EventEmitter();req.destroy=()=>{};
  req.end=body=>{call.body=body;queueMicrotask(()=>{
   const a=answer(url,options),res=new EventEmitter();res.statusCode=a.status??200;res.headers=a.headers??{};res.resume=()=>{};
   callback(res);if(res.statusCode===200){res.emit("data",a.body);res.emit("end");}
  });};return req;
 };
 t.mock.method(https,"request",request);t.mock.method(http,"request",request);return calls;
}
test("PausaVPN (M Light) is discoverable without changing m-light or .pausa routes",t=>{
 environment(t,{CLOUD_SERVER_VPN_CATALOG_VERSION:""});
 const snapshot=catalog();
 const card=snapshot.apps.find(x=>x.id==="m-light");
 assert(card);
 assert.equal(card.name,"PausaVPN (M Light)");
 assert.equal(card.decodeEnabled,true); // enabled provider with unchanged id and remote
 assert(snapshot.catalogVersion>=93,"PausaVPN is published from catalog version 93 onward");
 const supplied=SUPPLIED_INTEGRATIONS.find(x=>x.id==="m-light");
 assert(supplied);
 assert.equal(supplied.name,card.name);
 assert.deepEqual(supplied.extensions,["pausa"]);
 assert.deepEqual(supplied.textPrefixes,["pausa://"]);
 assert.equal(publicFormats().find(x=>x.suffix==="pausa")?.name,
    "PausaVPN (M Light) 3.1.55");
 assert.equal(publicTextFormats().find(x=>x.prefix==="pausa://")?.name,
    "PausaVPN (M Light)");
 assert.equal(supplied.catalogModule,"M_Light.py");
 assert.equal(supplied.fileModule,"M_Light_archivos.py");
});

test("all supplied catalog methods reach pinned fixed sources and operator controls",async t=>{
 environment(t,{SPDECODE_DTUNNEL_REQUEST_ID:"synthetic-authorized-account",SPDECODE_FMT_VPN_GITHUB_TOKEN:"synthetic-fmt-github-token",SPDECODE_RH_TUNNEL_GITHUB_TOKEN:"synthetic-rh-github-token",SPDECODE_CLOUD_CUSTOM_GITHUB_TOKEN:"synthetic-cloud-custom-token",SPDECODE_NOYPI_GITHUB_TOKEN:"synthetic-noypi-token",SPDECODE_UTLOOPLITE_API_KEY:"synthetic-utlooplite-key",SPDECODE_HUMTUNNELPLUS_GITHUB_TOKEN:"synthetic-humtunnelplus-token",SPDECODE_RHSECURELITE_GITHUB_TOKEN:"synthetic-rhsecurelite-token",SPDECODE_KAYS_API_KEY:"synthetic-kays-api-key-0001",SPDECODE_KAYS_APP_KEY:"synthetic-kays-app-key",SPDECODE_KAYS_PAYLOAD_SECRET:"ab".repeat(32),SPDECODE_KAYS_DEVICE_ID:"ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEF",SPDECODE_EXOTIC_TUNNEL_PLUS_CATALOG_TOKEN:"synthetic-exotic-token",SPDECODE_FREE_ACESS_PANEL_URL:"https://panel.example.invalid",SPDECODE_FREE_ACESS_ACCESS_KEY:"00000000-0000-4000-8000-000000000001",SPDECODE_TECHPLUG_CODE:"TPP-AAAAAAAAAAAAAAAA",SPDECODE_SINGAPORE_PLUS_HMAC_SECRET:"synthetic-singapore-secret-0001",SPDECODE_VPN2027_HMAC_SECRET:"synthetic-vpn2027-secret"});const calls=network(t,url=>({body:Buffer.from(url.href.includes("custom-codes1")?"[]":url.href.includes("kv_app_catalog")?JSON.stringify({plugs:[],servers:[],requestable:[]}):url.href.includes("kv_app_boot")?JSON.stringify({keys:[]}):url.href.includes("usermatrix")?JSON.stringify({success:true,data:{servers:[{id:1,Access_Granted:0}],summary:null}}):"synthetic encrypted response")}));
 assert.equal(SUPPLIED_INTEGRATIONS.length,159); // CAT 167 +omega-tunnel // CAT 165 +arthur-vpn existingBroker +jeph-bf-vpn SUPPLIED_STATIC // CAT 164 same tanda +creeb-vpn/+ayaz-private-vpn; // CAT 164 same tanda +exotic-tunnel-plus; CAT 164 same tanda: +boost/+solid-tunnel-vpn/+stark-vpn-reloaded FILE_ONLY // CAT 164: +vpn-lurzavic/the-king-vpn/ssh-t-project/zr-conecta-vpn, same tanda +stm-tunnel/angelonet/silkroad-vpn (CAT 161: +kays-vpn)
 for(const item of SUPPLIED_CATALOG_ITEMS){
  assert(PUBLIC_PROVIDER_IDS.includes(item.id));
  const card=catalog().apps.find(x=>x.id===item.id);assert(card);assert(iconFor(item.id).bytes.length);
  assert.equal(card.decodeEnabled,Boolean(item.remote)&&catalogDefaultEnabled(item.id));
  if(!item.remote){assert(!providerIds().includes(item.id));continue;}
  assert(providerIds().includes(item.id));
  if(item.id==="catnet-vpn")continue; // Dedicated preflight protocol has its own regressions.
  if(["stark-vpn-reloaded","jeph-bf-vpn","vpn-unlimited-proxy-hotspot-fast"].includes(item.id)){ // Static supplied: marker only, zero network.
   const beforeStatic=calls.length;
   const marker=JSON.parse((await downloadVpnCatalog(item.id)).toString());
   assert.deepEqual(marker,{kind:"spdecode-supplied-static-v1",providerId:item.id});
   assert.equal(calls.length,beforeStatic);continue;}
  // CAT 164 existingBroker gRPC/REST downloaders have their own
  // mocked-transport regressions (cat164-tanda.test.mjs); the
  // https/http mocks here cannot serve http2 gRPC.
  if(["vpn-lurzavic","the-king-vpn","ssh-t-project","zr-conecta-vpn","angelonet","silkroad-vpn","boost","arthur-vpn","singapore-plus-vpn","techplug-vpn"].includes(item.id))continue;
  const before=calls.length,result=await downloadVpnCatalog(item.id);
  assert(result.length);assert(calls.length>before);
  assert(calls.slice(before).every(x=>x.options.lookup));
 }
 const requestFor=id=>calls.find(x=>x.url.href===suppliedRequests(id)[0].url);
 assert.equal(requestFor("at-net-vpn").body.toString(),"hash=xsandokUpdatex");
 assert.equal(requestFor("at-net-vpn").url.href,"https://strongteam.co/api/atnetvpnnew/");
 assert.equal(requestFor("rnv-tunnel-vpn").body.toString(),"hash=xsandokUpdatex");
 assert.equal(requestFor("rnv-tunnel-vpn").url.href,"https://strongteam.co/api/rnvtunnelnew/");
 assert.equal(requestFor("reg-tunnel").body.toString(),"hash=xsandokUpdatex");
 assert.equal(requestFor("reg-tunnel").url.href,"https://strongteam.co/api/regtunnelnew/");
 assert.equal(requestFor("jetroi").body.toString(),"hash=xsandokUpdatex");
 assert.equal(requestFor("jetroi").url.href,"https://strongteam.co/api/bcnetlitenew/");
 assert.equal(requestFor("shield-tunnel").body.toString(),"hash=xsandokUpdatexx");
 assert.equal(requestFor("shield-tunnel").url.href,"https://strongteam.co/api/oneshieldtunnelnew/");
 assert.equal(requestFor("dtunnel-mod").options.headers["dtunnel-token"],"synthetic-authorized-account");
 assert(!JSON.stringify(catalog()).includes("synthetic-authorized-account"));
 assert(!JSON.stringify(catalog()).includes("catalogModule"));
});
test("FMT and RH tokens reach only their pinned sources with Bearer authorization",async t=>{
 const tokens={SPDECODE_FMT_VPN_GITHUB_TOKEN:"synthetic-fmt-github-token",
  SPDECODE_RH_TUNNEL_GITHUB_TOKEN:"synthetic-rh-github-token"};
 environment(t,tokens);const calls=network(t);
 for(const [id,key] of [["fmt-vpn","SPDECODE_FMT_VPN_GITHUB_TOKEN"],
                       ["rh-tunnel-lite","SPDECODE_RH_TUNNEL_GITHUB_TOKEN"]]){
  const before=calls.length;await downloadVpnCatalog(id);
  assert.equal(calls.length,before+1);
  assert.equal(calls[before].url.hostname,"api.github.com");
  assert.equal(calls[before].options.headers.Authorization,"Bearer "+tokens[key]);
  assert(!JSON.stringify(catalog()).includes(tokens[key]));
  for(const invalid of [undefined,"","bad\r\nInjected: yes"]){
   if(invalid===undefined)delete process.env[key];else process.env[key]=invalid;
   assert.equal(providerEnabled(id),false);
   await assert.rejects(()=>downloadVpnCatalog(id),{code:"REMOTE_NOT_CONFIGURED"});
   assert.equal(calls.length,before+1);
  }
  process.env[key]=tokens[key];
 }
});
test("DTunnel uses the authorized script default; invalid explicit IDs never trigger downloads",async t=>{
 environment(t,{SPDECODE_DTUNNEL_REQUEST_ID:""});const calls=network(t);
 assert(providerIds().includes("dtunnel-mod"));assert.equal(providerEnabled("dtunnel-mod"),true);
 assert(catalog().apps.find(x=>x.id==="dtunnel-mod").decodeEnabled);
 await downloadVpnCatalog("dtunnel-mod");
 assert(calls[0].options.headers["dtunnel-token"]===DEFAULT_DTUNNEL_REQUEST_ID);
 assert(!JSON.stringify(catalog()).includes(DEFAULT_DTUNNEL_REQUEST_ID));
 assert(!JSON.stringify(SUPPLIED_INTEGRATIONS).includes(DEFAULT_DTUNNEL_REQUEST_ID));
 const before=calls.length;
 for(const value of ["bad\r\nInjected: yes","x".repeat(513)]){
  process.env.SPDECODE_DTUNNEL_REQUEST_ID=value;assert.equal(providerEnabled("dtunnel-mod"),false);
  await assert.rejects(()=>downloadVpnCatalog("dtunnel-mod"),{code:"REMOTE_NOT_CONFIGURED"});
 }
 await assert.rejects(()=>downloadVpnCatalog("at-net-vpn","https://attacker.invalid/"),{code:"UNSUPPORTED_FORMAT"});
 assert.equal(calls.length,before);
});
test("supplied routes reject private DNS, redirects, HTML and truncated empty replies",async t=>{
 environment(t);
 const calls=network(t,()=>({status:302,headers:{location:"https://attacker.invalid/"}}));
 await assert.rejects(()=>downloadVpnCatalog("rev-hunter"),{code:"REMOTE_NETWORK_DENIED"});
 assert.equal(calls.length,1);
 t.mock.method(dns,"lookup",async()=>[{address:"127.0.0.1",family:4}]);
 await assert.rejects(()=>downloadVpnCatalog("rev-hunter"),{code:"REMOTE_NETWORK_DENIED"});
 assert.equal(calls.length,1);
});
test("DTunnel broker to real isolated worker preserves every stored profile",async t=>{
 environment(t,{SPDECODE_DTUNNEL_REQUEST_ID:"synthetic-account",WORKER_INTERNAL_URL:"http://decoder-worker:8787"});
 const raw=readFileSync(new URL("../../../decoders/Python/apps/DTunnel_Mod/catalog_sample.b64",import.meta.url));
 const expected=JSON.parse(readFileSync(new URL("../../../decoders/Python/apps/DTunnel_Mod/catalog_sample.json",import.meta.url)));
 network(t,()=>({body:raw}));
 const response=await loadServerVpnResult("dtunnel-mod",{fetchImpl:async(url,options)=>{
  const script="import sys,json,base64;from cloud.workers.python.engine import decode_provider_catalog;r=json.load(sys.stdin);print(json.dumps(decode_provider_catalog(r['providerId'],base64.b64decode(r['dataBase64']))))";
  const p=spawnSync(process.env.SPC_QA_PYTHON||"python3",["-c",script],{cwd:new URL("../../../",import.meta.url),input:options.body,encoding:"utf8",timeout:15000,maxBuffer:4*1024*1024});
  assert.equal(p.status,0,"isolated catalog worker must succeed");return new Response(p.stdout,{status:200});
 }});
 assert.equal(response.status,200);const result=await response.json();
 const digest=x=>createHash("sha256").update(JSON.stringify(x)).digest("hex");
 assert.equal(digest(result.structuredJson),digest(expected));assert.equal(result.structuredJson.length,49);
});
test("new worker results cannot substitute a provider, truncate JSON or hide partial output",async t=>{
 environment(t,{WORKER_INTERNAL_URL:"http://decoder-worker:8787"});
 const id="pukang-vpn",doc={Servers:[{name:"synthetic"}],Networks:[]};
 const good={status:"success",kind:"vpn_catalog",providerId:id,rawText:JSON.stringify(doc),structuredJson:doc,isPartial:false};
 const call=value=>fetchWorker("server-vpn",{providerId:id},{workerToken:"synthetic"},{fetchImpl:async()=>Response.json(value)});
 assert.equal((await call(good)).status,200);
 for(const bad of [{...good,providerId:"dtunnel-mod"},{...good,rawText:"{}"},{...good,isPartial:true}])
  await assert.rejects(()=>call(bad),/INVALID_WORKER_RESULT/);
});
