import {suppliedProviderIds} from "../lib/supplied-integrations.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {catalog,iconFor,CATALOG_VERSION,RECHECK_SECONDS,activeCatalogVersion,PARTIAL_CATALOG_IDS} from "../lib/server-vpn-catalog.mjs";
import {POST as list} from "../app/api/v1/server-vpn/catalog/route.js";
import {POST as getIcon} from "../app/api/v1/server-vpn/icon/route.js";

const body=(content)=>new Request("https://api.spdecode.xyz/api/v1/server-vpn/test",{
  method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(content),
});
test("HA Tunnel original PNG and the validated fixed updater are available",()=>{
 const app=catalog({availability:{"ha-tunnel-plus":true}}).apps.find(x=>x.id==="ha-tunnel-plus");
 assert.equal(app.name,"HA Tunnel Plus");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"42aa9743f5d430933257f0023af2182f2dcc6ae41a8930a9ca38e9f397ac3ab8");
 assert.equal(iconFor(app.id).bytes.length,20416);
});
test("original provider PNGs match the public digest and never contain secrets",()=>{
 const values=catalog();assert.equal(values.catalogVersion,CATALOG_VERSION);
 assert.equal(RECHECK_SECONDS,900);assert.ok(values.apps.length>=67);
 const ids=new Set();
 for(const app of values.apps) {
   assert(!ids.has(app.id));ids.add(app.id);
   assert(!("url" in app) && !("secret" in app));
   const icon=iconFor(app.id);
   assert(icon.bytes.length>32);
   assert.equal(icon.mimeType,"image/png");
   assert.equal(icon.bytes.subarray(0,icon.mimeType==="image/png"?8:4).toString("hex"),icon.mimeType==="image/png"?"89504e470d0a1a0a":"52494646");
   assert.equal(createHash("sha256").update(icon.bytes).digest("hex"),app.iconSha256);
 }
 assert.equal(catalog().apps.find(x=>x.id==="hx-tunnel").name,"HX Tunnel VPN");
});
test("version match returns only a cheap unchanged response",async()=>{
 const response=await list(body({knownVersion:CATALOG_VERSION}));
 assert.equal(response.status,200);
 const data=await response.json();assert.equal(data.unchanged,true);
 assert.equal(data.catalogVersion,CATALOG_VERSION);assert(!("apps" in data));
});
test("current catalog still invalidates the release-57 Android catalog cache",async()=>{
 const response=await list(body({knownVersion:57}));
 assert.equal(response.status,200);
 const data=await response.json();
 assert.equal(data.unchanged,false);
 assert.equal(data.catalogVersion,CATALOG_VERSION);
 assert.ok(CATALOG_VERSION>=79);
 assert(data.apps.some(x=>x.id==="http-jireh"));
 assert(data.apps.some(x=>x.id==="jyfast-vpn-ultra"));
});
test("new version returns catalog and invalid bodies fail closed",async()=>{
 const response=await list(body({knownVersion:0}));
 const data=await response.json();assert.equal(response.status,200);
 assert.equal(data.unchanged,false);assert.ok(data.apps.length>=67);
 for(const invalid of [{knownVersion:-1},{url:"http://127.0.0.1/"},{knownVersion:"1"}]) {
   assert.equal((await list(body(invalid))).status,400);
 }
});
test("Wolf catalog refreshes a release-58 cache with its original icon",async()=>{
 const response=await list(body({knownVersion:58}));
 const data=await response.json();
 assert.equal(response.status,200);assert.equal(data.unchanged,false);
 assert.equal(data.catalogVersion,CATALOG_VERSION);assert(CATALOG_VERSION>58);
 assert.equal(data.apps.find(x=>x.id==="wolf-custom-vpn").iconSha256,
   "4e403e8f44b840eadb67af9062d0b0455ffc88c37706bee4b949ca94513fa1c0");
});
test("only registered icon identifiers are served",async()=>{
 const found=await getIcon(body({id:"hx-tunnel"}));
 assert.equal(found.status,200);
 const icon=await found.json();
 assert.equal(icon.id,"hx-tunnel");
 assert.equal(createHash("sha256").update(Buffer.from(icon.contentBase64,"base64")).digest("hex"),icon.sha256);
 assert.equal((await getIcon(body({id:"../secrets"}))).status,400);
 assert.equal((await getIcon(body({id:"missing"}))).status,404);
});

import {providerIds,providerEnabled,downloadVpnCatalog} from "../lib/server-vpn-provider.mjs";
test("only fixed catalog providers are eligible for remote broker",async()=>{
  assert.deepEqual(providerIds().sort(),[...new Set(["24clan-green","4u-tunnel-lite","7net-vpn","abowaged-vpn","ac-tunnel-vpn","alfaisal-tunnel-plus","alsaher-vip","alsaherfree","am-tunnel-lite","asl-tunnel","any-vpn","apna-vpn","aura-net-vpn","austroplus-vpn","bd-net-vpn","bshield-net","catnet-vpn","creeb-tunnel","custom","dgm-tunnel","dtunnel-vpn","enaa-tunnel","exoticfast-vpn","fnf-tunnel-bd","focus-vpn-cloud","freedom-vpn","gcp-vpn","genis-vpn","gtk-vpn","ha-tunnel-plus","halcon-r-net","http-conexion","http-fenixvpn","http-internet-infinito","http-jireh","http-socketclay","http-wakko","hx-tunnel","irfan-vpn","izph-vpn-pro","jyfast-vpn-ultra","katiba-vpn","kham-vpn","ksh-vpn","litron-pro-vpn","litron-vpn","maya-tun-pro","md-proxy-vpn","megatunnel","mkk-hyper","mm-tunnel","mnr-tunnel-plus","mtm-tunnel-lite","msy-vpn","mx-tunnel-pro","my-tunnel-proxy","namo-vpn","netcol-vpn","netflux-vpn","onspace-vpn","opentunnel-ssh","pm-tunnel-lite","pulse-tunnel","rjc-tunnel-pro","rmp-tunnel-lite","rmp-tunnel-pro","robust-tunnel","royal-tunnel","sentinel-tunnel","speicers-pro-vpn","speicers-turbo-vpn","speigo-vpn-configs","speigo-vpn-ssh","stlray-vpn","superflash-vpn","teamhz-plus","thaivpn-connect","thailand-vpn","trv-tunnel","tss-tunnel","tunneldoom-vpn","tunneltweak","turbomx-vpn","tx-tunnel","ultra-tunnel","v2ray-injector","v2ray-tunnel-plus","vip-snipher-pro","ways-tunnel","wolf-custom-vpn","winzap-vpn","xhypher-tunnel-pro","xxpicore-tunnel","zig-tunnel",...suppliedProviderIds()])].sort());
  for(const id of providerIds()) assert.equal(providerEnabled(id,{CLOUD_SERVER_VPN_ENABLED:"false"}),false);
  assert.equal(providerEnabled("https://attacker.invalid/",{CLOUD_SERVER_VPN_ENABLED:"true"}),false);
  await assert.rejects(()=>downloadVpnCatalog("https://attacker.invalid/"),{code:"UNSUPPORTED_FORMAT"});
});

test("deployment version is monotonic and rejects rollback",()=>{
 assert.equal(activeCatalogVersion({}),CATALOG_VERSION);
 assert.equal(activeCatalogVersion({CLOUD_SERVER_VPN_CATALOG_VERSION:"11"}),CATALOG_VERSION);
 assert.equal(activeCatalogVersion({CLOUD_SERVER_VPN_CATALOG_VERSION:"12"}),CATALOG_VERSION);
 for(const value of ["-1","0","1","2","3","4","5","6","7","8","9","10","abc","3.4","0003","9999999999"]) {
   assert.throws(()=>activeCatalogVersion({CLOUD_SERVER_VPN_CATALOG_VERSION:value}));
 }
});

test("DTunnel Mod is enabled with the owner's authorized server default and keeps its original icon",async t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const record=catalog().apps.find(app=>app.id==="dtunnel-mod");
 assert(record);
 assert.equal(record.name,"DTunnel Mod");
 assert.equal(record.decodeEnabled,true);
 assert.equal(catalog({availability:{"dtunnel-mod":true}}).apps.find(app=>app.id==="dtunnel-mod").decodeEnabled,true);
 assert.equal(catalog({availability:{"dtunnel-mod":false}}).apps.find(app=>app.id==="dtunnel-mod").decodeEnabled,false);
 const result=await getIcon(body({id:"dtunnel-mod"}));
 assert.equal(result.status,200);
 const icon=await result.json();
 assert.equal(icon.id,"dtunnel-mod");
 const bytes=Buffer.from(icon.contentBase64,"base64");
 assert.equal(bytes.subarray(0,8).toString("hex"),"89504e470d0a1a0a");
 assert.equal(icon.sha256,createHash("sha256").update(bytes).digest("hex"));
 assert.equal(icon.sha256,"9eefafb521cd0ebd568918798aaeb657ec9989ad96b16347bae0951d8d742d9d");
});

// Live catalog validated 2026-11-14 (v5.43, 29 servers, 105 tweaks): the
// card is decoding-enabled and serves the verified 512x512 store PNG
// synced 2026-11-15 (261,386 bytes). Pending-catalog gating (option A/B)
// is a deployment decision for the owner, not a code default here.
test("Royal live catalog is enabled with its verified icon",async t=>{
 const previous=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(previous===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=previous;});
 const royal=catalog().apps.find(x=>x.id==="royal-tunnel");
 assert(royal);assert.equal(royal.decodeEnabled,true);
 assert.equal(royal.iconSha256,"56e6ef0898653e632f54f16966ad7bdbbcfcc7149ca86a3c72b79f20208dbfb8");
 const response=await getIcon(body({id:"royal-tunnel"}));assert.equal(response.status,200);
 const value=await response.json();const bytes=Buffer.from(value.contentBase64,"base64");
 assert.equal(bytes.length,261386);
 assert.equal(createHash("sha256").update(bytes).digest("hex"),"56e6ef0898653e632f54f16966ad7bdbbcfcc7149ca86a3c72b79f20208dbfb8");
});

// Live catalog validated 2026-11-22 (v1.3.41, 27 servers, 376 tweaks): the
// card is decoding-enabled and serves the 512x512 icon remuxed from the
// 300x300 APK launcher icon (216,321 bytes). The icon is NOT the exact
// APK bytes (see manifest icon.policy); owner confirmation pending.
test("MAYA TUN PRO live catalog is enabled with its verified icon",async t=>{
 const previous=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(previous===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=previous;});
 const app=catalog().apps.find(x=>x.id==="maya-tun-pro");
 assert(app);assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"7749e091a93dba4bb5f64372c8b4d795aabf621e2af8ea2112aca412eeaa2e00");
 const response=await getIcon(body({id:"maya-tun-pro"}));assert.equal(response.status,200);
 const value=await response.json();const bytes=Buffer.from(value.contentBase64,"base64");
 assert.equal(bytes.length,216321);
 assert.equal(createHash("sha256").update(bytes).digest("hex"),"7749e091a93dba4bb5f64372c8b4d795aabf621e2af8ea2112aca412eeaa2e00");
});


// Live catalog validated 2026-11-24 (v1.0.49, 5 servers, 78 networks): the
// card is decoding-enabled and serves the exact 1280x1279 launcher PNG
// from the 18.1 .apks (718,879 bytes).
test("Ways Tunnel live catalog is enabled with its verified icon",async t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const app=catalog().apps.find(x=>x.id==="ways-tunnel");
 assert(app);assert.equal(app.name,"Ways Tunnel");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"4394211fa756d4d31752aee9deeee10b284b881f29e0a012a925720a2e0af00e");
 const response=await getIcon(body({id:"ways-tunnel"}));assert.equal(response.status,200);
 const value=await response.json();const bytes=Buffer.from(value.contentBase64,"base64");
 assert.equal(bytes.length,718879);
 assert.equal(createHash("sha256").update(bytes).digest("hex"),"4394211fa756d4d31752aee9deeee10b284b881f29e0a012a925720a2e0af00e");
});

test("SocketClay original icon and verified remote source follow provider availability",t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const app=catalog({availability:{"http-socketclay":true}}).apps.find(x=>x.id==="http-socketclay");
 assert(app);assert.equal(app.name,"HTTP SocketClay");assert.equal(app.decodeEnabled,true);
 assert.equal(catalog({availability:{"http-socketclay":false}}).apps.find(x=>x.id==="http-socketclay").decodeEnabled,false);
 assert.equal(app.iconSha256,"8a09f5b74e445f859532809204c3a543b05b6fa89be8844b655191e17690f101");
 assert.equal(providerEnabled("http-socketclay",{CLOUD_SERVER_VPN_ENABLED:"true"}),true);
});

test("Wakko original icon and verified remote source follow provider availability",t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const app=catalog({availability:{"http-wakko":true}}).apps.find(x=>x.id==="http-wakko");
 assert(app);assert.equal(app.name,"HTTP Wakko");assert.equal(app.decodeEnabled,true);
 assert.equal(catalog({availability:{"http-wakko":false}}).apps.find(x=>x.id==="http-wakko").decodeEnabled,false);
 assert.equal(app.iconSha256,"77d7f0647746000fea1dee4ae0dff7189214e649944de226fc07d864971f520a");
 assert.equal(providerEnabled("http-wakko",{CLOUD_SERVER_VPN_ENABLED:"true"}),true);
});

test("TunelGuard keeps its original icon while the build-128 updater returns 404",async t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const app=catalog({availability:{"tunelguard-vpn":true}}).apps.find(x=>x.id==="tunelguard-vpn");
 assert(app);assert.equal(app.name,"TunelGuard VPN");assert.equal(app.decodeEnabled,false);
 assert.equal(app.iconSha256,"bdc4bca16e4c9fc0c446e90cf683eef1fe57f7a10de9c451e8c5ec30890f3f6a");
 assert.equal(providerEnabled("tunelguard-vpn",{CLOUD_SERVER_VPN_ENABLED:"true"}),false);
 assert(!providerIds().includes("tunelguard-vpn"));
 await assert.rejects(()=>downloadVpnCatalog("tunelguard-vpn"),{code:"UNSUPPORTED_FORMAT"});
 const response=await getIcon(body({id:"tunelguard-vpn"}));assert.equal(response.status,200);
 assert.equal((await response.json()).sha256,app.iconSha256);
});

test("V2ray Tunnel Plus original icon and verified remote source follow provider availability",t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const app=catalog({availability:{"v2ray-tunnel-plus":true}}).apps.find(x=>x.id==="v2ray-tunnel-plus");
 assert(app);assert.equal(app.name,"V2ray Tunnel Plus");assert.equal(app.decodeEnabled,true);
 assert.equal(catalog({availability:{"v2ray-tunnel-plus":false}}).apps.find(x=>x.id==="v2ray-tunnel-plus").decodeEnabled,false);
 assert.equal(app.iconSha256,"b87f9c792ec5271da31e255cf957e02abf8fbafd0f1f2737549f232d47cfb47f");
 assert.equal(providerEnabled("v2ray-tunnel-plus",{CLOUD_SERVER_VPN_ENABLED:"true"}),true);
});

test("EUT VPN retains the original bundled icon while its API requires an accepted session",()=>{
 const app=catalog().apps.find(x=>x.id==="eut-vpn");
 assert(app);assert.equal(app.name,"EUT VPN");assert.equal(app.decodeEnabled,false);
 assert.equal(app.iconSha256,"2eccb242b95264ef0b7f5b503dbfb244fe579f70fe7418ce1576bd95b328e048");
 assert(!providerIds().includes("eut-vpn"));
});

test("GTK VPN stays visible but disabled while credentials require Play Integrity",()=>{
 const app=catalog({availability:{"gtk-vpn":true}}).apps.find(x=>x.id==="gtk-vpn");
 assert(app);assert.equal(app.name,"GTK VPN");assert.equal(app.decodeEnabled,false);
});

test("Focus original launcher icon and validated source follow provider controls",()=>{
 const app=catalog({availability:{"focus-vpn-cloud":true}}).apps.find(x=>x.id==="focus-vpn-cloud");
 assert.equal(app.name,"Focus VPN Cloud");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"81b351e2ce9b578db175da44c521f72aaaa136b1d40a7a3759a211c3becb9164");
 assert.equal(catalog({availability:{"focus-vpn-cloud":false}}).apps.find(x=>x.id==="focus-vpn-cloud").decodeEnabled,false);
});

test("FreedomVPN original icon and verified source follow provider availability",()=>{
 const app=catalog({availability:{"freedom-vpn":true}}).apps.find(x=>x.id==="freedom-vpn");
 assert.equal(app.name,"FreedomVPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"70750ce9d34de700556f0c3db93c1a3677ebbe581c06ba267833e449ded63234");
 assert.equal(catalog({availability:{"freedom-vpn":false}}).apps.find(x=>x.id==="freedom-vpn").decodeEnabled,false);
});

test("Internet Infinito original icon and verified source follow provider availability",()=>{
 const app=catalog({availability:{"http-internet-infinito":true}}).apps.find(x=>x.id==="http-internet-infinito");
 assert.equal(app.name,"HTTP Internet Infinito");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"93917c9c260d4d7fe7633d57f64f654f9dd800837bac186517f884dfb04c7efa");
 assert.equal(catalog({availability:{"http-internet-infinito":false}}).apps.find(x=>x.id==="http-internet-infinito").decodeEnabled,false);
});

test("MegaTunnel original icon and real validated source follow provider controls",()=>{
 const app=catalog({availability:{"megatunnel":true}}).apps.find(x=>x.id==="megatunnel");
 assert.equal(app.name,"MegaTunnel");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"aa9a6c221895ee6f525c8cae66acbee10bc1d5ab9d91bcd70e03930fd274a192");
 assert.equal(catalog({availability:{"megatunnel":false}}).apps.find(x=>x.id==="megatunnel").decodeEnabled,false);
});


test("Mx Tunnel PRO exact original icon and real validated catalog follow provider controls",()=>{
 const app=catalog({availability:{"mx-tunnel-pro":true}}).apps.find(x=>x.id==="mx-tunnel-pro");
 assert.equal(app.name,"Mx Tunnel PRO");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"e533df6792db791255152d871904f302674c9f4cba9c118a13abe4bb55bff20d");
 assert.equal(catalog({availability:{"mx-tunnel-pro":false}}).apps.find(x=>x.id==="mx-tunnel-pro").decodeEnabled,false);
});


test("OnSpace VPN lossless original launcher and verified paired sources follow provider controls",()=>{
 const app=catalog({availability:{"onspace-vpn":true}}).apps.find(x=>x.id==="onspace-vpn");
 assert.equal(app.name,"OnSpace VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"59a6de90b34c625913705585ed6e0f2115b661015c656d9a0c43fdd036a5b232");
 assert.equal(catalog({availability:{"onspace-vpn":false}}).apps.find(x=>x.id==="onspace-vpn").decodeEnabled,false);
});


test("ProNeet build 96: usuario live, token blank, partial card enabled",async t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const app=catalog({availability:{"proneet-vpn":true}}).apps.find(x=>x.id==="proneet-vpn");
 assert.equal(app.name,"ProNeet VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.partial,true);
 assert.equal(app.iconSha256,"3158eca3593b48108561aea234d3015f3e0e3c3c05fe4454bd86e78984aa1693");
 assert(providerIds().includes("proneet-vpn"));assert.equal(providerEnabled("proneet-vpn",{CLOUD_SERVER_VPN_ENABLED:"true"}),true);
 assert.equal(catalog({availability:{"proneet-vpn":false}}).apps.find(x=>x.id==="proneet-vpn").decodeEnabled,false);
 // Paired sources only: the default "servers" source is not valid.
 await assert.rejects(()=>downloadVpnCatalog("proneet-vpn"),{code:"UNSUPPORTED_FORMAT"});
});


test("RJC TUNNEL PRO original PNG and verified live catalog follow provider controls",()=>{
 const app=catalog({availability:{"rjc-tunnel-pro":true}}).apps.find(x=>x.id==="rjc-tunnel-pro");
 assert.equal(app.name,"RJC TUNNEL PRO");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"cbfa6c1555e6c9839c915b0e49b381a551099807c28fe1927bd9b33b79fb0476");
 assert.equal(catalog({availability:{"rjc-tunnel-pro":false}}).apps.find(x=>x.id==="rjc-tunnel-pro").decodeEnabled,false);
});


test("RMP TUNNEL PRO exact original icon and real validated source follow provider controls",()=>{
 const app=catalog({availability:{"rmp-tunnel-pro":true}}).apps.find(x=>x.id==="rmp-tunnel-pro");
 assert.equal(app.name,"RMP TUNNEL PRO");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"c00e5d70987cf08e1b868be5800962569abd16e98f86d9e4bc999f71e1405527");
 assert.equal(catalog({availability:{"rmp-tunnel-pro":false}}).apps.find(x=>x.id==="rmp-tunnel-pro").decodeEnabled,false);
});

test("RMP TUNNEL LITE exact original icon and real validated source follow provider controls",()=>{
 const app=catalog({availability:{"rmp-tunnel-lite":true}}).apps.find(x=>x.id==="rmp-tunnel-lite");
 assert.equal(app.name,"RMP TUNNEL LITE");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"157565e9f1d1aafdb1b4cb90da76f9e844088137d30e4a285b73d38a1932f0b1");
 assert.equal(catalog({availability:{"rmp-tunnel-lite":false}}).apps.find(x=>x.id==="rmp-tunnel-lite").decodeEnabled,false);
});


test("SuperFlash original PNG and validated paired sources follow provider controls",()=>{
 const app=catalog({availability:{"superflash-vpn":true}}).apps.find(x=>x.id==="superflash-vpn");
 assert.equal(app.name,"SuperFlash VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"69a0efc8ac0e713e705c7935524e340b99f7dd5c6404cdb4162cd60b0deae214");
 assert.equal(catalog({availability:{"superflash-vpn":false}}).apps.find(x=>x.id==="superflash-vpn").decodeEnabled,false);
});


test("TurboMX original PNG and validated paired sources follow provider controls",()=>{
 const app=catalog({availability:{"turbomx-vpn":true}}).apps.find(x=>x.id==="turbomx-vpn");
 assert.equal(app.name,"TurboMX VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"3f9f45bb05d49cb20a84d3fa86c90981a7e52287c13a3acf157d5cc1068b7945");
 assert.equal(catalog({availability:{"turbomx-vpn":false}}).apps.find(x=>x.id==="turbomx-vpn").decodeEnabled,false);
});


test("UT Loop keeps its original icon visible while its official remote response remains unvalidated",async t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 const app=catalog({availability:{"ut-loop-pro-vpn":true}}).apps.find(x=>x.id==="ut-loop-pro-vpn");
 assert(app);assert.equal(app.name,"UT Loop Pro VPN");assert.equal(app.decodeEnabled,false);
 assert.equal(app.iconSha256,"5d6882cc639f4cef2ff78cb46529362226aaf921f91bf174574b0e69731ef38c");
 assert(!providerIds().includes("ut-loop-pro-vpn"));
 assert.equal(providerEnabled("ut-loop-pro-vpn",{CLOUD_SERVER_VPN_ENABLED:"true"}),false);
 await assert.rejects(()=>downloadVpnCatalog("ut-loop-pro-vpn"),{code:"UNSUPPORTED_FORMAT"});
 const response=await getIcon(body({id:"ut-loop-pro-vpn"}));assert.equal(response.status,200);
 assert.equal((await response.json()).sha256,app.iconSha256);
});


test("Xhypher original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"xhypher-tunnel-pro":true}}).apps.find(x=>x.id==="xhypher-tunnel-pro");
 assert.equal(app.name,"Xhypher Tunnel Pro");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"f32f6d6c2044ee507741b4b389f53b9fc03922800deaac66cda1dd094ece9e72");
 assert.equal(catalog({availability:{"xhypher-tunnel-pro":false}}).apps.find(x=>x.id==="xhypher-tunnel-pro").decodeEnabled,false);
});

test("7NET original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"7net-vpn":true}}).apps.find(x=>x.id==="7net-vpn");
 assert.equal(app.name,"7NET VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"a6eac9703f48f4890f29a093178526e841984f8d5915fbc187a9e895da6a538c");
 assert.equal(catalog({availability:{"7net-vpn":false}}).apps.find(x=>x.id==="7net-vpn").decodeEnabled,false);
});

test("GCP VPN original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"gcp-vpn":true}}).apps.find(x=>x.id==="gcp-vpn");
 assert.equal(app.name,"GCP VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"d65fec4b2cf0bf4325235b7a676c913b587e5f438a8313342fbbd1560a040a3a");
 assert.equal(catalog({availability:{"gcp-vpn":false}}).apps.find(x=>x.id==="gcp-vpn").decodeEnabled,false);
});

test("NetFlux VPN original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"netflux-vpn":true}}).apps.find(x=>x.id==="netflux-vpn");
 assert.equal(app.name,"NetFlux VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"0fd1bf191d2d162c458ed032c53e96da55e5d13d94931f26eab0d9a20610898a");
 assert.equal(catalog({availability:{"netflux-vpn":false}}).apps.find(x=>x.id==="netflux-vpn").decodeEnabled,false);
});

test("PM Tunnel Lite original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"pm-tunnel-lite":true}}).apps.find(x=>x.id==="pm-tunnel-lite");
 assert.equal(app.name,"PM Tunnel Lite");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"cd38af8be4d17162c0481008f7a7882b287d7dc5731d3fee3b794b315f43218d");
 assert.equal(iconFor("pm-tunnel-lite").bytes.length,295765);
 assert.equal(catalog({availability:{"pm-tunnel-lite":false}}).apps.find(x=>x.id==="pm-tunnel-lite").decodeEnabled,false);
});


// Live catalog validated 2026-11-22 (v4.6, 172 free servers, 137 payloads):
// the card is decoding-enabled and serves the exact original 479x440 PNG
// from the APK (30,105 bytes; no 512x512 icon exists in the APK). The old
// am-tunnel-lite-vpn card (remote:null) was removed 2026-11-22 by Pedro's decision.
test("AM Tunnel Lite original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"am-tunnel-lite":true}}).apps.find(x=>x.id==="am-tunnel-lite");
 assert.equal(app.name,"AM Tunnel Lite");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"ad8aab869a41fd23aa1bff5c976c589ae73738192a8d475c3fcc36edd1da2d7a");
 assert.equal(iconFor("am-tunnel-lite").bytes.length,30105);
 assert.equal(catalog({availability:{"am-tunnel-lite":false}}).apps.find(x=>x.id==="am-tunnel-lite").decodeEnabled,false);
});

// Live catalog validated 2026-11-23 (config_version 1, 19 countries, 177 servers, 0 VIP):
// the card is decoding-enabled and serves the exact original 192x192 launcher PNG
// from the APK (21,447 bytes; NOT resized to 512x512).
test("WinzapVPN original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"winzap-vpn":true}}).apps.find(x=>x.id==="winzap-vpn");
 assert.equal(app.name,"HTTP WinzapVPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"319b2dbfdf696276d87c6135c104113e750b4dbb663f96b1e9fc6573d4d538ea");
 assert.equal(iconFor("winzap-vpn").bytes.length,21447);
 assert.equal(catalog({availability:{"winzap-vpn":false}}).apps.find(x=>x.id==="winzap-vpn").decodeEnabled,false);
});


// Live catalog validated 2026-11-24 (Version 7.34, 90 servers, 792 networks):
// the card is decoding-enabled and serves the 192x192 launcher PNG
// from the XAPK (44,744 bytes; Lanczos-resized 240x240 -> 192x192).
test("B SHIELD NET original PNG and validated complete catalog follow provider controls",()=>{
 const app=catalog({availability:{"bshield-net":true}}).apps.find(x=>x.id==="bshield-net");
 assert.equal(app.name,"B SHIELD NET");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"d5c5889522c25eca76109e033e555bc0f0767af0b4c3fd605497dc7e11e9bbea");
 assert.equal(iconFor("bshield-net").bytes.length,44744);
 assert.equal(catalog({availability:{"bshield-net":false}}).apps.find(x=>x.id==="bshield-net").decodeEnabled,false);
});

// Live catalog validated 2026-11-25 (catalog_version 64, 3 servers, 18 configs):
// the card is decoding-enabled and serves the 192x192 launcher PNG (10,938 bytes).
test("MSY VPN Tunnel original PNG and validated catalog follow provider controls",()=>{
 const app=catalog({availability:{"msy-vpn":true}}).apps.find(x=>x.id==="msy-vpn");
 assert.equal(app.name,"MSY VPN Tunnel");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"a16da50aad2e6f1792c7c648c42f6f912383be37593feb0d6660252d8ef72632");
 assert.equal(iconFor("msy-vpn").bytes.length,10938);
 assert.equal(catalog({availability:{"msy-vpn":false}}).apps.find(x=>x.id==="msy-vpn").decodeEnabled,false);
});

// Live catalog validated 2026-11-25 (Version 9.9.72, 4 servers):
// the card is decoding-enabled and serves the 192x192 launcher PNG (51,127 bytes).
test("AlsaherFree original PNG and validated catalog follow provider controls",()=>{
 const app=catalog({availability:{"alsaherfree":true}}).apps.find(x=>x.id==="alsaherfree");
 assert.equal(app.name,"AlsaherFree");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"63a6876558012894d5daf288b52d83eb9ded0c599a54d5a9e2146f4e4f5a5ac1");
 assert.equal(iconFor("alsaherfree").bytes.length,51127);
 assert.equal(catalog({availability:{"alsaherfree":false}}).apps.find(x=>x.id==="alsaherfree").decodeEnabled,false);
});

// Live catalog validated 2026-11-25 (Version 1.0.102, 9 servers all premium,
// 1077 networks, 201 payloads): the card is decoding-enabled and serves the
// 192x192 launcher PNG (29,081 bytes).
test("PULSE TUNNEL VPN original PNG and validated catalog follow provider controls",()=>{
 const app=catalog({availability:{"pulse-tunnel":true}}).apps.find(x=>x.id==="pulse-tunnel");
 assert.equal(app.name,"PULSE TUNNEL VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"4fe21dcfede2cbdeddc9b7866b5a9592f7aaa315b2e4d3592d7daa46d143392c");
 assert.equal(iconFor("pulse-tunnel").bytes.length,29081);
 assert.equal(catalog({availability:{"pulse-tunnel":false}}).apps.find(x=>x.id==="pulse-tunnel").decodeEnabled,false);
});

// Live catalog validated 2026-11-25 (Version 2.8, 3 servers, 63 networks):
// the card is decoding-enabled and serves the 192x192 launcher PNG (19,030 bytes).
test("IRFAN VPN V3 original PNG and validated catalog follow provider controls",()=>{
 const app=catalog({availability:{"irfan-vpn":true}}).apps.find(x=>x.id==="irfan-vpn");
 assert.equal(app.name,"IRFAN VPN V3");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"79c386e54474dee496f17d6b2db5dd99932c678c59f9f20608dac9be348955cb");
 assert.equal(iconFor("irfan-vpn").bytes.length,19030);
 assert.equal(catalog({availability:{"irfan-vpn":false}}).apps.find(x=>x.id==="irfan-vpn").decodeEnabled,false);
});

// Live catalog validated 2026-11-25 (Version 1.12, 57 servers, 235 networks;
// 21 values in 15 networks stay encrypted): the card is decoding-enabled
// and serves the 192x192 launcher PNG (63,179 bytes).
test("Katiba VPN original PNG and validated catalog follow provider controls",()=>{
 const app=catalog({availability:{"katiba-vpn":true}}).apps.find(x=>x.id==="katiba-vpn");
 assert.equal(app.name,"Katiba VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"f8b505c082e27cca6ca47d9c1a551cc3aa8180a39bcbcdb9567ebcbb483df314");
 assert.equal(iconFor("katiba-vpn").bytes.length,63179);
 assert.equal(catalog({availability:{"katiba-vpn":false}}).apps.find(x=>x.id==="katiba-vpn").decodeEnabled,false);
});

// Live catalog validated 2026-11-25 (Version 436, 16 profiles; gRPC +
// server secret): the card is decoding-enabled and serves the 192x192
// launcher PNG (20,476 bytes).
test("DTunnel VPN original PNG and validated catalog follow provider controls",()=>{
 const app=catalog({availability:{"dtunnel-vpn":true}}).apps.find(x=>x.id==="dtunnel-vpn");
 assert.equal(app.name,"DTunnel VPN");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"3770fa3f3d681d975fc8df351413257805a7fd30477bd64ca06a83d5d617e272");
 assert.equal(iconFor("dtunnel-vpn").bytes.length,20476);
 assert.equal(catalog({availability:{"dtunnel-vpn":false}}).apps.find(x=>x.id==="dtunnel-vpn").decodeEnabled,false);
});

// Mehaf VPN is FILE_ONLY (no live catalog): it is not a catalog item, so
// the icon route does not serve it (iconFor returns null for non-ITEMS ids,
// same as TOP-PLUG-SA in CAT 99) — but the supplied icon file ships in
// public/server-vpn-icons/, 192x192 launcher PNG (60,736 bytes).
test("Mehaf VPN file-only icon ships with its verified hash",()=>{
 const bytes=readFileSync(new URL("../public/server-vpn-icons/mehaf-vpn.png",import.meta.url));
 assert.equal(bytes.length,60736);
 assert.equal(createHash("sha256").update(bytes).digest("hex"),"ae570627f97387b3af30b6aa89048ee2bba32756f180e4e0a139341fede01f57");
});


// CREEB VPN has a validated offline reader; this card cannot download yet.
test("CREEB VPN remains disabled even with global availability",()=>{
 const app=catalog({availability:{"creeb-vpn":true}}).apps.find(x=>x.id==="creeb-vpn");
 assert.equal(app.name,"CREEB VPN");assert.equal(app.decodeEnabled,false);
 assert.equal(app.iconSha256,createHash("sha256").update(iconFor("creeb-vpn").bytes).digest("hex"));
});

test("MM Tunnel keeps its original PNG and enables the validated hash POST",()=>{
 const app=catalog({availability:{"mm-tunnel":true}}).apps.find(x=>x.id==="mm-tunnel");
 assert.equal(app.name,"MM Tunnel");
 assert.equal(app.iconSha256,"be2bb0a69da20838aaa46c388ab898a33b84cab59ccdad7413b76eac21b7b211");
 assert.equal(iconFor("mm-tunnel").bytes.length,109337);
 assert.equal(app.decodeEnabled,true);
 assert.equal(providerEnabled("mm-tunnel",{CLOUD_SERVER_VPN_ENABLED:"true"}),true);
 assert(providerIds().includes("mm-tunnel"));
});

test("Tx original icon and verified fixed catalog follow individual availability",()=>{
 const app=catalog({availability:{"tx-tunnel":true}}).apps.find(x=>x.id==="tx-tunnel");
 assert.equal(app.name,"Tx Tunnel");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"cc0507ce55fb41623379091f70732a932fb5df7c2f1b1c6e7875b1448f887772");
 assert.equal(iconFor("tx-tunnel").bytes.length,312819);
 assert.equal(catalog({availability:{"tx-tunnel":false}}).apps.find(x=>x.id==="tx-tunnel").decodeEnabled,false);
});

// Live catalog validated 2026-11-28 (plain-text feed, no catalog version,
// no snapshot timestamp; HTTP 200, 1,639 B, 7 arjienx:// links, 1 real
// profile + 6 backend templates): the card is decoding-enabled and serves
// the 512x512 PNG rasterized from the adaptive vector icon (15,467 bytes;
// the APK ships no launcher PNG).
test("Custom original PNG and validated live catalog follow provider controls",()=>{
 const app=catalog({availability:{"custom":true}}).apps.find(x=>x.id==="custom");
 assert(app);assert.equal(app.name,"Custom");assert.equal(app.decodeEnabled,true);
 assert.equal(app.iconSha256,"79a32931851b86fd50d75a5ea9ee89db05e1726661da7b3dcf5e0d72304a82ff");
 assert.equal(iconFor("custom").bytes.length,15467);
 assert.equal(catalog({availability:{"custom":false}}).apps.find(x=>x.id==="custom").decodeEnabled,false);
 assert.equal(providerEnabled("custom",{CLOUD_SERVER_VPN_ENABLED:"true"}),true);
 assert(providerIds().includes("custom"));
});

test("CAT 163 partial card metadata only on deterministic partials",()=>{
 assert.equal(CATALOG_VERSION,171); // CAT 167 +omega-tunnel
 const apps=catalog().apps;
 const flagged=apps.filter(app=>app.partial===true).map(app=>app.id).sort();
 assert.deepEqual(flagged,[...PARTIAL_CATALOG_IDS].sort());
 for(const id of ["mm-tunnel","katiba-vpn","teamhz-plus","shield-tunnel",
     "bee-vpn","deeptune-vpn","at-net-vpn","reg-tunnel","mk-tunnel-vpn","kays-vpn"])
   assert.equal(apps.find(app=>app.id===id).partial,true,id);
 // Conditional/disabled/source-dependent partials: no static flag.
 for(const id of ["maya-tun-pro","edoz-tunnel-pro","mkk-hyper","docnet-vpn","gtk-vpn"])
   assert.notEqual(apps.find(app=>app.id===id)?.partial,true,id);
});
