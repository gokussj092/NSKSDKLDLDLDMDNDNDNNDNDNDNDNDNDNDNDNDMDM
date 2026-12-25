import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import http2 from "node:http2";
import {EventEmitter} from "node:events";
import {downloadVpnCatalog,providerIds,providerEnabled}
 from "../lib/server-vpn-provider.mjs";
import {CATALOG_VERSION,SERVER_VPN_METHODS,iconFor}
 from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests,suppliedProviderConfigured}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";

// CAT 164 tanda (2026-12-20, Pedro order): VPN LURZAVIC 5.0.0/1935,
// TRY MOS 5.0.0/3 (card like conecta-http, not supplied), THE KING VPN
// 5.0.0/100 (DTunnel gRPC getConfigsV2, complete live, 0 sealed) and
// SSH T PROJECT 1.1.5/6018 + ZR CONECTA VPN 1.1.6/456 (VTunnel,
// complete live, shared vt://vtunnel:// text registered once).
const UUID="11111111-2222-3333-4444-555555555555";
const ENV={
 CLOUD_SERVER_VPN_ENABLED:"true",
 SPDECODE_VPN_LURZAVIC_REQUEST_ID:UUID,
 SPDECODE_TRYMOS_REQUEST_ID:UUID,
 SPDECODE_THEKINGVPN_REQUEST_ID:UUID,
 SPDECODE_SSHTPROJECT_CLIENT_ID:"synthetic-ssh-client-id",
 SPDECODE_ZR_CONECTA_VPN_APP_ID:"synthetic-zr-app-id",
 SPDECODE_ANGELONET_REQUEST_ID:UUID,
 SPDECODE_SILKROAD_VPN_REQUEST_ID:UUID,
 SPDECODE_BOOST_ANDROID_ID:"0123456789abcdef",
 SPDECODE_EXOTIC_TUNNEL_PLUS_CATALOG_TOKEN:"synthetic-exotic-token",
};
function environment(t,extra=ENV){
 for(const [key,value] of Object.entries(extra)){
  const old=process.env[key];process.env[key]=value;
  t.after(()=>{if(old===undefined)delete process.env[key];
   else process.env[key]=old;});
 }
}
function grpcFrame(message){
 const header=Buffer.alloc(5);
 header.writeUInt32BE(message.length,1);
 return Buffer.concat([header,message]);
}
function grpcNetwork(t,payload){
 const calls=[];
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 t.mock.method(http2,"connect",(authority,options)=>{
  calls.push({authority});
  const client=new EventEmitter();
  client.destroy=()=>{};
  client.request=headers=>{
   const stream=new EventEmitter();
   stream.close=()=>{};
   stream.end=frame=>{
    calls.push({headers,frame});
    queueMicrotask(()=>{
     stream.emit("response",{":status":200});
     stream.emit("data",grpcFrame(payload));
     stream.emit("trailers",{"grpc-status":"0"});
     stream.emit("end");
    });
   };
   return stream;
  };
  options.lookup(new URL(authority).hostname,{},(error,address)=>{
   calls.push({lookup:address});
  });
  return client;
 });
 return calls;
}

test("CAT 167 counts: 225 apps, 150 supplied, 157 text, version 167",t=>{
 environment(t);
 assert.equal(CATALOG_VERSION,171); // CAT 167 +omega-tunnel
 assert.equal(SERVER_VPN_METHODS.length,232); // CAT 165 +arthur-vpn/+jeph-bf-vpn // +Stark static supplied card
 assert.equal(SUPPLIED_INTEGRATIONS.length,160); // CAT 165 +arthur-vpn/+jeph-bf-vpn // +creeb-vpn supplied CONNECTED (card already counted) +ayaz-private-vpn FILE_ONLY
 assert.equal(publicTextFormats().length,163); // CAT 169 +vipsnipherpro:// +npvtunnel://join recognition
 // No catalog() here: it converts all 216 vendor icons and sharp is
 // not installed in catalog-integrity CI (CAT 161 lesson). Roster,
 // supplied inventory, text formats and the five new icons pin counts.
 for(const id of ["vpn-lurzavic","trymos","the-king-vpn",
                  "ssh-t-project","zr-conecta-vpn","crissenhz-servers",
                  "stm-tunnel","angelonet","silkroad-vpn","boost","solid-tunnel-vpn","exotic-tunnel-plus"]){
  assert(SERVER_VPN_METHODS.some(x=>x.id===id),id);
  // BOOST original icon is 384px: iconFor would convert it with
  // sharp, which catalog-integrity CI does not install (CAT 161
  // lesson); the served catalog normalizes it to 192px in prod.
  if(id!=="boost")assert.equal(iconFor(id).mimeType,"image/png",id);
  if(id!=="stm-tunnel"){assert(providerIds().includes(id),id);
  assert.equal(providerEnabled(id),true,id);}
 }
 // TRY MOS is a plain card like conecta-http, never a supplied entry.
 assert(!SUPPLIED_INTEGRATIONS.some(x=>x.id==="trymos"));
 // Stark VPN Reloaded: static supplied card (extracted copy only,
 // partial-honest), provider enabled without env/token.
 const stark=SUPPLIED_INTEGRATIONS.find(x=>x.id==="stark-vpn-reloaded");
 assert(stark&&stark.catalogState==="SUPPLIED_STATIC"&&stark.staticCatalog===true);
 assert.deepEqual(stark.requests,[]);
 assert(SERVER_VPN_METHODS.some(x=>x.id==="stark-vpn-reloaded"));
 assert.equal(SUPPLIED_CATALOG_ITEMS.find(x=>x.id==="stark-vpn-reloaded")?.remote,"stark-vpn-reloaded");
 assert(providerIds().includes("stark-vpn-reloaded"));
 assert.equal(providerEnabled("stark-vpn-reloaded"),true);
 assert.equal(iconFor("stark-vpn-reloaded").mimeType,"image/png");
 for(const id of ["vpn-lurzavic","the-king-vpn","ssh-t-project","zr-conecta-vpn","stm-tunnel","angelonet","silkroad-vpn","boost","solid-tunnel-vpn","exotic-tunnel-plus"]){
  const item=SUPPLIED_CATALOG_ITEMS.find(x=>x.id===id);
  assert(item,id);
  assert.equal(item.remote,id);
 }
 // Shared VTunnel text registered exactly once, dt:// stays Dark Tunnel.
 const prefixes=publicTextFormats().map(x=>x.prefix);
 assert.equal(prefixes.filter(p=>p==="vt://").length,1);
 assert.equal(prefixes.filter(p=>p==="vtunnel://").length,1);
 assert.equal(prefixes.filter(p=>p==="dt://").length,1);
 assert.equal(prefixes.filter(p=>p==="stm://").length,1);
 assert.equal(prefixes.filter(p=>p==="hexsecure://").length,1);
 assert.equal(prefixes.filter(p=>p==="exotictunnelplus://").length,1);
 assert(!JSON.stringify(SERVER_VPN_METHODS).includes(UUID));
 // CAT 164 same tanda: CREEB VPN 50.6/56 supplied CONNECTED (card
 // already counted remote:null, now enabled; live v3.6 complete
 // while bypassActive) + Ayaz Private VPN FILE_ONLY (no card) +
 // LinkLayer 3.12.3/96 supplied update + ANY exact repeat.
 const creeb=SUPPLIED_INTEGRATIONS.find(x=>x.id==="creeb-vpn");
 assert(creeb&&creeb.versionCode===56&&creeb.catalogState==="CONNECTED");
 assert.equal(SUPPLIED_CATALOG_ITEMS.find(x=>x.id==="creeb-vpn")?.remote,"creeb-vpn");
 assert(providerIds().includes("creeb-vpn"));
 assert.equal(providerEnabled("creeb-vpn"),true);
 assert.equal(iconFor("creeb-vpn").mimeType,"image/png");
 const creebReq=suppliedRequests("creeb-vpn")[0];
 assert.equal(creebReq.url,"https://app.creebnet.com/api/app-update-manifest");
 assert.equal(creebReq.method,"POST");
 const creebBody=JSON.parse(creebReq.body.toString());
 assert.equal(creebBody.integrityToken,"");
 assert.equal(creebBody.packageName,"com.creebtunnel.vpn");
 assert(creebBody.nonce&&creebBody.diagnostics.eventId);
 const ayaz=SUPPLIED_INTEGRATIONS.find(x=>x.id==="ayaz-private-vpn");
 assert(ayaz&&ayaz.catalogState==="FILE_ONLY");
 assert.deepEqual(ayaz.requests,[]);
 assert.deepEqual(ayaz.extensions,["ayaz","bagrani"]);
 assert(!SERVER_VPN_METHODS.some(x=>x.id==="ayaz-private-vpn"));
 const link=SUPPLIED_INTEGRATIONS.find(x=>x.id==="linklayer");
 assert(link&&link.versionCode===96&&link.versionName==="3.12.3");
 assert(SERVER_VPN_METHODS.some(x=>x.id==="any-vpn"));
});

test("CAT 164 DTunnel white-labels download over mocked gRPC, fail closed without secret",async t=>{
 environment(t);
 for(const id of ["vpn-lurzavic","trymos","the-king-vpn","angelonet","silkroad-vpn"]){
  const data=Buffer.from("SYNTHETIC-DATA-"+id);
  const message=Buffer.concat([Buffer.from([0x0a,data.length]),data]);
  const calls=grpcNetwork(t,message);
  assert.deepEqual(await downloadVpnCatalog(id),data,id);
  const request=calls.find(c=>c.headers);
  assert.equal(calls[0].authority,"https://grpc.dtunnel.com.br");
  assert.equal(request.headers[":path"],
   "/com.app.config.ConfigService/getConfigsV2");
  assert.equal(request.headers["client-version"],"5.0.0");
  assert(request.frame.includes(Buffer.from(UUID,"utf8")));
  t.mock.restoreAll();
 }
 // Missing / non-UUID secret never triggers a download.
 for(const [id,env] of [["vpn-lurzavic","SPDECODE_VPN_LURZAVIC_REQUEST_ID"],
                        ["trymos","SPDECODE_TRYMOS_REQUEST_ID"],
                        ["the-king-vpn","SPDECODE_THEKINGVPN_REQUEST_ID"],
                        ["angelonet","SPDECODE_ANGELONET_REQUEST_ID"],
                        ["silkroad-vpn","SPDECODE_SILKROAD_VPN_REQUEST_ID"]]){
  delete process.env[env];
  await assert.rejects(()=>downloadVpnCatalog(id),
   {code:"REMOTE_NOT_CONFIGURED"},id);
  process.env[env]="not-a-uuid";
  await assert.rejects(()=>downloadVpnCatalog(id),
   {code:"REMOTE_NOT_CONFIGURED"},id);
  process.env[env]=UUID;
 }
});

test("ZR CONECTA VPN downloads the protobuf bundle over mocked gRPC",async t=>{
 environment(t);
 const payload=Buffer.from([0x0a,0x02,0x08,0x01]); // synthetic proto
 const calls=grpcNetwork(t,payload);
 assert.deepEqual(await downloadVpnCatalog("zr-conecta-vpn"),payload);
 assert.equal(calls[0].authority,"https://grpc-vtunnel.sshtproject.com");
 const request=calls.find(c=>c.headers);
 assert.equal(request.headers[":path"],
  "/com.app.config.ConfigService/GetConfigBundle");
 assert.equal(request.headers["x-app-id"],"synthetic-zr-app-id");
 assert.equal(request.headers["x-vtunnel-reply"],"native-grpc");
 assert(request.headers["x-device-id"]);
 assert.equal(Buffer.from(request.headers["x-vtunnel-nonce-bin"],"base64").length,32);
 assert.equal(request.frame.length,5); // empty request message
 delete process.env.SPDECODE_ZR_CONECTA_VPN_APP_ID;
 await assert.rejects(()=>downloadVpnCatalog("zr-conecta-vpn"),
  {code:"REMOTE_NOT_CONFIGURED"});
});

test("SSH T PROJECT follows only the fixed origin-to-panel redirect",async t=>{
 environment(t);
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 const calls=[];
 t.mock.method(https,"request",(url,options,callback)=>{
  calls.push({url,options});
  const req=new EventEmitter();req.destroy=()=>{};
  req.end=()=>{
   queueMicrotask(()=>{
    const res=new EventEmitter();res.resume=()=>{};
    if(url.hostname==="grpc-vtunnel.sshtproject.com"){
     res.statusCode=301;
     res.headers={location:
      "https://painel-vtunnel.sshtproject.com/api/v1/config/bundle"};
     callback(res);
    }else{
     res.statusCode=200;res.headers={};
     callback(res);
     res.emit("data",Buffer.from('{"configs":[]}'));
     res.emit("end");
    }
   });
  };
  return req;
 });
 const data=await downloadVpnCatalog("ssh-t-project");
 assert.equal(data.toString(),'{"configs":[]}');
 assert.equal(calls.length,2);
 assert.equal(calls[0].options.headers["X-App-Id"],
  "synthetic-ssh-client-id");
 assert.equal(calls[1].url.hostname,"painel-vtunnel.sshtproject.com");
 assert.equal(calls[1].options.headers["X-App-Id"],
  "synthetic-ssh-client-id");
 assert(calls.every(c=>c.options.lookup));
 delete process.env.SPDECODE_SSHTPROJECT_CLIENT_ID;
 await assert.rejects(()=>downloadVpnCatalog("ssh-t-project"),
  {code:"REMOTE_NOT_CONFIGURED"});
});

test("SSH T PROJECT refuses any other redirect target",async t=>{
 environment(t);
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 t.mock.method(https,"request",(url,options,callback)=>{
  const req=new EventEmitter();req.destroy=()=>{};
  req.end=()=>queueMicrotask(()=>{
   const res=new EventEmitter();res.resume=()=>{};
   res.statusCode=301;
   res.headers={location:"https://attacker.invalid/api/v1/config/bundle"};
   callback(res);
  });
  return req;
 });
 await assert.rejects(()=>downloadVpnCatalog("ssh-t-project"),
  {code:"REMOTE_NETWORK_DENIED"});
});

// BOOST same tanda: guest + main/game/stream over mocked https; the
// mock cannot decrypt the AES session, so it echoes a synthetic
// encrypted envelope built from the V-Encrypt-Key is impossible
// without the private key -- instead assert fail-closed without the
// android_id env and that the card/provider are registered above.
test("BOOST fails closed without android_id secret",async t=>{
 environment(t);
 delete process.env.SPDECODE_BOOST_ANDROID_ID;
 await assert.rejects(()=>downloadVpnCatalog("boost"),
  {code:"REMOTE_NOT_CONFIGURED"});
 process.env.SPDECODE_BOOST_ANDROID_ID="not-hex!";
 await assert.rejects(()=>downloadVpnCatalog("boost"),
  {code:"REMOTE_NOT_CONFIGURED"});
});

test("BOOST guest request shape over mocked https",async t=>{
 environment(t);
 const calls=[];
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 t.mock.method(https,"request",(url,options,callback)=>{
  const call={url,options};calls.push(call);
  const req=new EventEmitter();req.destroy=()=>{};
  req.end=body=>{call.body=body;queueMicrotask(()=>{
   const res=new EventEmitter();res.statusCode=200;res.headers={};res.resume=()=>{};
   callback(res);
   res.emit("data",Buffer.from(JSON.stringify({error_code:10059,error:"synthetic"})));
   res.emit("end");
  });};
  return req;
 });
 await assert.rejects(()=>downloadVpnCatalog("boost"),
  {code:"REMOTE_RESPONSE_INVALID"});
 assert.equal(calls.length,1);
 assert.equal(calls[0].url.href,"https://api.getboost.app/api/v2/sso/oath_login");
 assert.equal(calls[0].options.method,"POST");
 assert.equal(calls[0].options.headers["V-App-Sn"],"fastnode");
 assert.equal(calls[0].options.headers["V-App-Version"],"3.7.11");
 assert(calls[0].options.headers["V-Encrypt-Key"].length>100);
 assert.equal(calls[0].options.headers["V-Run-Model"],undefined);
 const sent=JSON.parse(calls[0].body.toString("utf8"));
 assert.equal(typeof sent.data,"string");
 assert(!calls[0].body.toString("utf8").includes("0123456789abcdef"));
});

test("Exotic Tunnel Plus token travels only via secretQuery env",async t=>{
 environment(t);
 const [request]=suppliedRequests("exotic-tunnel-plus");
 assert.equal(new URL(request.url).hostname,"exoticfastvip.xyz");
 assert.equal(new URL(request.url).searchParams.get("json"),"synthetic-exotic-token");
 assert(!JSON.stringify(SUPPLIED_INTEGRATIONS).includes("synthetic-exotic-token"));
 delete process.env.SPDECODE_EXOTIC_TUNNEL_PLUS_CATALOG_TOKEN;
 assert.equal(suppliedProviderConfigured("exotic-tunnel-plus"),false);
 assert.throws(()=>suppliedRequests("exotic-tunnel-plus"),/REMOTE_NOT_CONFIGURED/);
 process.env.SPDECODE_EXOTIC_TUNNEL_PLUS_CATALOG_TOKEN="bad token with spaces";
 assert.equal(suppliedProviderConfigured("exotic-tunnel-plus"),false);
});
