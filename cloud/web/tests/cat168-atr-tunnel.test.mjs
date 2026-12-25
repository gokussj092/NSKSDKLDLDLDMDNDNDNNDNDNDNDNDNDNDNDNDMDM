import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS,catalog,PARTIAL_CATALOG_IDS}
 from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,
 suppliedProviderConfigured,suppliedRequests}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {PENDING_CATALOGS,catalogDefaultEnabled}
 from "../lib/catalog-provider-policy.mjs";

// CAT 168 same tanda (2026-12-22, not deployed): +ATR TUNNEL 1.3/13
// supplied CONNECTED (RENZ modo 0/1/2, live Version 2.1.79,
// 31 servers/1035 networks, 6343 fields opened/0 sealed complete;
// catalog token only secretQuery env, never git; .atrtunnel carrier
// + .js/.rj update file, atrtunnel:// text synthetic complete, real
// sample missing; zam:// cloud not connected, embedded GitHub
// token not used, no real link; forensic UNSAFE).
// Counts apps 227, formats 356, supplied 152, text 158.
test("CAT 168 counts and atr-tunnel connected entry",()=>{
 assert.equal(CATALOG_VERSION,172);
 assert.equal(SERVER_VPN_METHODS.length,233);
 assert.equal(SUPPLIED_INTEGRATIONS.length,161);
 assert.equal(publicTextFormats().length,164);
 assert.equal(publicFormats().length,360);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="atr-tunnel");
 assert(item);assert.equal(item.catalogState,"CONNECTED");
 assert.equal(item.package,"dev.speedx.vip.vip");
 assert.equal(item.versionCode,13);assert.equal(item.versionName,"1.3");
 assert.deepEqual(item.extensions,["atrtunnel","js","rj"]);
 assert.deepEqual(item.textPrefixes,["atrtunnel://"]);
 assert.equal(item.requests.length,1);
 assert.equal(item.requests[0].url,"https://habibipro.xyz/api/app");
 assert.deepEqual(item.requests[0].secretQuery,
  {param:"json",env:"SPDECODE_ATR_TUNNEL_CATALOG_TOKEN"});
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="atr-tunnel"&&x.remote==="atr-tunnel"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="atr-tunnel"));
 assert(!Object.hasOwn(PENDING_CATALOGS,"atr-tunnel"));
 assert.equal(catalogDefaultEnabled("atr-tunnel"),true);
 assert(!PARTIAL_CATALOG_IDS.includes("atr-tunnel"));
 const app=catalog().apps.find(x=>x.id==="atr-tunnel");
 assert(app);assert(!app.partial);
 // Fail-closed without the env token; configured with a valid one.
 assert.equal(suppliedProviderConfigured("atr-tunnel",{}),false);
 assert.throws(()=>suppliedRequests("atr-tunnel",{}),/REMOTE_NOT_CONFIGURED/);
 const env={SPDECODE_ATR_TUNNEL_CATALOG_TOKEN:"test-token-1234567890"};
 assert.equal(suppliedProviderConfigured("atr-tunnel",env),true);
 const req=suppliedRequests("atr-tunnel",env)[0];
 assert.equal(new URL(req.url).searchParams.get("json"),env.SPDECODE_ATR_TUNNEL_CATALOG_TOKEN);
 // Formats registered exactly once; zam:// cloud not registered.
 assert.equal(publicTextFormats().filter(x=>x.prefix==="atrtunnel://").length,1);
 assert.equal(publicTextFormats().filter(x=>x.prefix==="zam://").length,0);
 assert.equal(publicFormats().filter(x=>x.suffix==="atrtunnel").length,1);
});
