import test from "node:test";
import assert from "node:assert/strict";
import {createCipheriv,createHash,createHmac} from "node:crypto";
import {CATALOG_VERSION,SERVER_VPN_METHODS,catalog,PARTIAL_CATALOG_IDS}
 from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,
 suppliedProviderConfigured,suppliedRequests}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {singaporePlusConfigured,singaporePlusAppListRequest,
 singaporePlusSessionRequest,singaporePlusDecryptBundle,
 singaporePlusPackBundle} from "../lib/singapore-plus-protocol.mjs";

// CAT 169 (2026-12-24, not deployed): +FastCrypt/Singapore Plus
// (partial, signed broker)/VPN static/Bolt Shield/Nitro cards,
// +TAMJ Connect FILE_ONLY formats
// partial (no card); repeats Litron/Shield LTZ3 complete, Xtra
// version only. VPN - 2027 removed by Pedro order (session
// config only, no server list). Counts apps/cards 232, formats 359 (.npvtsub NPV repeat), supplied 158,
// text 162 (npvtunnel://join recognized, creator retired),
// CATALOG_VERSION 169 once.
// CAT 170 pending (not deployed): NPV 124.0.38/578 repeat, counts unchanged
// (232/359/158/162), CATALOG_VERSION 170.
test("CAT 169 counts and entries",()=>{
 assert.equal(CATALOG_VERSION,171);
 assert.equal(SERVER_VPN_METHODS.length,232);
 assert.equal(SUPPLIED_INTEGRATIONS.length,160);
 assert.equal(publicFormats().length,360);
 assert.equal(publicTextFormats().length,163);
 const byId=id=>SUPPLIED_INTEGRATIONS.find(x=>x.id===id);
 for(const [id,state] of [["fastcrypt-vpn","CONNECTED"],
   ["singapore-plus-vpn","CONNECTED"],
   ["vpn-unlimited-proxy-hotspot-fast","SUPPLIED_STATIC"],
   ["bolt-shield","CONNECTED"],["nitro-vpn","CONNECTED"],
["tamj-connect","FILE_ONLY"]]){
  assert(byId(id),id);assert.equal(byId(id).catalogState,state,id);
  assert.equal(SUPPLIED_INTEGRATIONS.filter(x=>x.id===id).length,1,id);
 }
 // TAMJ: formats only, no card.
 assert(!SERVER_VPN_METHODS.some(x=>x.id==="tamj-connect"));
 assert.equal(publicFormats().filter(x=>x.suffix==="noc").length,1);
 assert.equal(publicTextFormats().filter(x=>x.prefix==="tamjconnect://").length,1);
 assert.equal(publicTextFormats().filter(x=>x.prefix==="opencfg://").length,1);
 // NPV Tunnel 124.0.37 repeat: .npvtsub once, cloud-only. The
 // historical creator/cloud link npvtunnel://join is recognized once
 // (honest retired error, same as the app); sealed stays unregistered.
 assert.equal(publicFormats().filter(x=>x.suffix==="npvtsub").length,1);
 assert.equal(publicFormats().find(x=>x.suffix==="npvtsub").offlineSupported,false);
 assert.equal(publicFormats().find(x=>x.suffix==="npvtsub").cloudSupported,true);
 assert.equal(publicTextFormats().filter(x=>x.prefix==="npvtunnel://join").length,1);
 assert(!publicTextFormats().some(x=>x.prefix==="sealed:"));
 // Repeats updated in place, not double-counted.
 assert.equal(byId("litron-vpn").versionCode,32);
 assert.equal(byId("litron-vpn").requests[0].url,
  "https://godtechprime.github.io/litron365.txt");
 assert.equal(byId("shield-vpn").versionCode,20);
 assert.equal(byId("shield-vpn").requests[0].url,
  "https://godtechprime.github.io/shield21.txt");
 assert.equal(byId("xtravpn").versionCode,78);
 assert.equal(byId("xtravpn").versionName,"1.0.51");
 assert.equal(byId("xtravpn").catalogState,"CUSTOM_CODE_URL_REQUIRED");
 for(const id of ["litron-vpn","shield-vpn"])
  assert.equal(SERVER_VPN_METHODS.filter(x=>x.id===id).length,1,id);
 assert.equal(SERVER_VPN_METHODS.filter(x=>x.id==="xtravpn").length,0);
 // SombraHN CAT 170 same tanda: FILE_ONLY, no card, .shn once.
 assert.equal(byId("sombrahn-vpn").catalogState,"FILE_ONLY");
 assert(!SERVER_VPN_METHODS.some(x=>x.id==="sombrahn-vpn"));
 assert.equal(publicFormats().filter(x=>x.suffix==="shn").length,1);
 assert.deepEqual(publicFormats().find(x=>x.suffix==="shn").credentialFields,["password","hwid"]);
 // N4 VPN CAT 171: FILE_ONLY, no card, .n4 once with password,
 // n4:// text once.
 assert.equal(byId("n4-vpn").catalogState,"FILE_ONLY");
 assert.equal(byId("n4-vpn").versionName,"1.0.11");
 assert(!SERVER_VPN_METHODS.some(x=>x.id==="n4-vpn"));
 assert.equal(publicFormats().filter(x=>x.suffix==="n4").length,1);
 assert.deepEqual(publicFormats().find(x=>x.suffix==="n4").credentialFields,["password"]);
 assert.equal(publicTextFormats().filter(x=>x.prefix==="n4://").length,1);
 // Partial label only on the honest partial of this tanda.
 assert(PARTIAL_CATALOG_IDS.includes("singapore-plus-vpn"));
 assert(!PARTIAL_CATALOG_IDS.includes("vpn-2027"));
 assert(!byId("vpn-2027"));
 assert(!SERVER_VPN_METHODS.some(x=>x.id==="vpn-2027"));
 const apps=catalog().apps;
 for(const id of ["singapore-plus-vpn"])
  assert.equal(apps.find(x=>x.id===id).partial,true,id);
 for(const id of ["fastcrypt-vpn","bolt-shield","nitro-vpn",
   "vpn-unlimited-proxy-hotspot-fast"])
  assert(!apps.find(x=>x.id===id).partial,id);
 assert.equal(byId("vpn-unlimited-proxy-hotspot-fast").staticCatalog,true);
 assert(SUPPLIED_CATALOG_ITEMS.some(
  x=>x.id==="vpn-unlimited-proxy-hotspot-fast"&&x.remote));
});

test("CAT 169 signed brokers fail closed without env secrets",()=>{
 assert.equal(singaporePlusConfigured({}),false);
 assert.equal(suppliedProviderConfigured("singapore-plus-vpn",{}),false);
 assert.throws(()=>suppliedRequests("singapore-plus-vpn",{}),
  /REMOTE_NOT_CONFIGURED/);
 const env={SPDECODE_SINGAPORE_PLUS_HMAC_SECRET:"synthetic-secret-0001"};
 assert.equal(suppliedProviderConfigured("singapore-plus-vpn",env),true);
 // Singapore signature shape: HMAC over the canonical string.
 const req=singaporePlusAppListRequest(env,1700000000);
 const body=req.body.toString();
 assert.equal(body,"action=app_list&device_id=a1b2c3d4e5f60708");
 const canon=["POST","/api/servers.php","1700000000",
  createHash("sha256").update(body).digest("hex"),
  "x-app-distribution:playstore",
  "x-app-package:com.redoy.myapplication"].join("\n");
 assert.equal(req.headers["X-App-Signature"],
  createHmac("sha256",env.SPDECODE_SINGAPORE_PLUS_HMAC_SECRET)
   .update(canon).digest("hex"));
 const session=singaporePlusSessionRequest(42,env,1700000000);
 assert.equal(session.url,
  "https://vpn.usermatrix.my.id/api/remote_session.php");
 assert.throws(()=>singaporePlusSessionRequest("1;DROP",env),
  /REMOTE_RESPONSE_INVALID/);
 assert(!JSON.stringify(catalog()).includes(
  env.SPDECODE_SINGAPORE_PLUS_HMAC_SECRET));
});

test("CAT 169 Singapore bundle decrypt + pack round-trip",()=>{
 const deviceId="a1b2c3d4e5f60708";
 const key=createHash("sha256").update(deviceId+"error502!").digest();
 const iv=Buffer.alloc(12,7);
 const cipher=createCipheriv("aes-256-gcm",key,iv);
 const plain=Buffer.from(JSON.stringify(
  {"1":{Vconfig:"vless://synthetic",Username:"u",Password:"p"}}));
 const ciphertext=Buffer.concat([cipher.update(plain),cipher.final()]);
 const bundle={alg:"AES-256-GCM-DEVICE-ID",
  iv:iv.toString("base64"),tag:cipher.getAuthTag().toString("base64"),
  ciphertext:ciphertext.toString("base64")};
 assert.equal(singaporePlusDecryptBundle(bundle,deviceId)["1"].Vconfig,
  "vless://synthetic");
 const packed=JSON.parse(singaporePlusPackBundle(
  [{id:1,Vconfig:"vless://synthetic"},{id:2,Vconfig:""}],null,1,[2])
  .toString());
 assert.equal(packed.kind,"spdecode-singapore-plus-v1");
 assert.equal(packed.opened,1);assert.deepEqual(packed.sealedIds,[2]);
});
