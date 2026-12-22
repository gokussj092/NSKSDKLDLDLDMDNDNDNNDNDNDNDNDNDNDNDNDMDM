import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import {EventEmitter} from "node:events";
import {createHash} from "node:crypto";
import {CATALOG_VERSION,SERVER_VPN_METHODS,catalog} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests,suppliedProviderConfigured}
 from "../lib/supplied-integrations.mjs";
import {freeAcessConfigured,freeAcessCatalogRequest,freeAcessDeviceKey}
 from "../lib/free-acess-protocol.mjs";
import {providerEnabled,downloadVpnCatalog} from "../lib/server-vpn-provider.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";

const ENV={SPDECODE_FREE_ACESS_PANEL_URL:"https://panel.example.invalid",
 SPDECODE_FREE_ACESS_ACCESS_KEY:"00000000-0000-4000-8000-000000000001"};

// CAT 166 same tanda (2026-12-21): Free Acess 1.0/1157 FILE_ONLY ->
// CONNECTED live card; counts apps 219, supplied 144, CAT stays 166.
test("CAT 166 counts and free-acess connected entry",()=>{
 assert.equal(CATALOG_VERSION,167); // CAT 167 +omega-tunnel
 assert.equal(SERVER_VPN_METHODS.length,223);
 assert.equal(SUPPLIED_INTEGRATIONS.length,148);
 assert.equal(publicTextFormats().length,154);
 assert.equal(publicFormats().length,355);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="free-acess");
 assert(item);assert.equal(item.catalogState,"CONNECTED");
 assert.deepEqual(item.extensions,["skvoid","sksrv"]);
 assert.deepEqual(item.textPrefixes,[]);
 assert.equal(item.requests.length,1);
 assert.equal(item.requests[0].freeAcessSecureMain,true);
 assert(!JSON.stringify(item).includes(ENV.SPDECODE_FREE_ACESS_ACCESS_KEY));
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="free-acess"&&x.remote==="free-acess"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="free-acess"));
});

test("free-acess secure-main request is env-built and exact",()=>{
 assert.equal(freeAcessConfigured(ENV),true);
 const expectedDeviceKey=createHash("sha256").update(
  "VOIDPRO_ONLINE_DEVICE_KEY_1_V2|com.freeacess.apk|0123456789abcdef|"+
  "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc")
  .digest("hex");
 assert.equal(freeAcessDeviceKey(),expectedDeviceKey);
 const request=freeAcessCatalogRequest(ENV);
 const url=new URL(request.url);
 assert.equal(url.origin,"https://panel.example.invalid");
 assert.equal(url.pathname,"/api/mobile/config/secure-main");
 assert.equal(url.searchParams.get("key"),ENV.SPDECODE_FREE_ACESS_ACCESS_KEY);
 assert.equal(url.searchParams.get("device_key"),expectedDeviceKey);
 assert.equal(url.searchParams.get("v"),"2");
 assert.equal(request.method,"GET");
 assert.equal(request.agent,"SocksRevive/secure-online-native");
 assert.deepEqual(request.headers,
  {Accept:"application/json","X-Secure-Online":"2"});
 assert.equal(suppliedProviderConfigured("free-acess",ENV),true);
 assert.equal(suppliedRequests("free-acess",ENV)[0].url,request.url);
 assert(!JSON.stringify(catalog()).includes(ENV.SPDECODE_FREE_ACESS_ACCESS_KEY));
 assert(!JSON.stringify(catalog()).includes("panel.example.invalid"));
});

test("free-acess unconfigured/invalid env fails closed, card disabled",t=>{
 for(const env of [{},{SPDECODE_FREE_ACESS_PANEL_URL:ENV.SPDECODE_FREE_ACESS_PANEL_URL},
   {SPDECODE_FREE_ACESS_ACCESS_KEY:ENV.SPDECODE_FREE_ACESS_ACCESS_KEY},
   {...ENV,SPDECODE_FREE_ACESS_PANEL_URL:"http://panel.example.invalid"},
   {...ENV,SPDECODE_FREE_ACESS_PANEL_URL:"https://panel.example.invalid/path"},
   {...ENV,SPDECODE_FREE_ACESS_ACCESS_KEY:"not-a-uuid"}]){
  assert.equal(freeAcessConfigured(env),false);
  assert.equal(suppliedProviderConfigured("free-acess",env),false);
  assert.throws(()=>freeAcessCatalogRequest(env),/REMOTE_NOT_CONFIGURED/);
 }
 const old={...process.env};
 Object.assign(process.env,{CLOUD_SERVER_VPN_ENABLED:"true"});
 delete process.env.SPDECODE_FREE_ACESS_PANEL_URL;
 delete process.env.SPDECODE_FREE_ACESS_ACCESS_KEY;
 t.after(()=>{for(const k of ["CLOUD_SERVER_VPN_ENABLED",
   "SPDECODE_FREE_ACESS_PANEL_URL","SPDECODE_FREE_ACESS_ACCESS_KEY"])
   if(old[k]===undefined)delete process.env[k];else process.env[k]=old[k];});
 assert.equal(providerEnabled("free-acess"),false);
 assert.equal(catalog().apps.find(x=>x.id==="free-acess").decodeEnabled,false);
 Object.assign(process.env,ENV);
 assert.equal(providerEnabled("free-acess"),true);
 assert.equal(catalog().apps.find(x=>x.id==="free-acess").decodeEnabled,true);
});

test("free-acess invalid key HTTP 404 degrades honest, no retry",async t=>{
 const old={...process.env};
 Object.assign(process.env,{CLOUD_SERVER_VPN_ENABLED:"true",...ENV});
 t.after(()=>{for(const k of ["CLOUD_SERVER_VPN_ENABLED",
   "SPDECODE_FREE_ACESS_PANEL_URL","SPDECODE_FREE_ACESS_ACCESS_KEY"])
   if(old[k]===undefined)delete process.env[k];else process.env[k]=old[k];});
 const calls=[];
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 t.mock.method(https,"request",(url,options,callback)=>{
  calls.push({url,options});const req=new EventEmitter();req.destroy=()=>{};
  req.end=()=>queueMicrotask(()=>{
   const res=new EventEmitter();res.statusCode=404;res.headers={};
   res.resume=()=>{};callback(res);});
  return req;});
 await assert.rejects(()=>downloadVpnCatalog("free-acess"),
  {code:"REMOTE_PROVIDER_UNAVAILABLE"});
 assert.equal(calls.length,1);
 assert.equal(calls[0].options.headers["X-Secure-Online"],"2");
 assert.equal(calls[0].options.headers["User-Agent"],
  "SocksRevive/secure-online-native");
});
