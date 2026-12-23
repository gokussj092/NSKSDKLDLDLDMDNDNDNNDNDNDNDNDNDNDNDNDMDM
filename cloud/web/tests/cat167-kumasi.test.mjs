import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";

// CAT 167 (2026-12-22, staging): +Kumasi VPN 205.0.0/205 supplied
// CONNECTED (GitHub-raw updater, live v1.7 12/152, 0 sealed; .kmv
// synthetic, real sample missing; no text prefix; cloud not connected).
test("CAT 167 counts and kumasi-vpn connected entry",()=>{
 assert.equal(CATALOG_VERSION,168);
 assert.equal(SERVER_VPN_METHODS.length,227);
 assert.equal(SUPPLIED_INTEGRATIONS.length,152);
 assert.equal(publicTextFormats().length,158);
 assert.equal(publicFormats().length,356);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="kumasi-vpn");
 assert(item);assert.equal(item.catalogState,"CONNECTED");
 assert.equal(item.package,"com.kumasi.kumasivpn");
 assert.deepEqual(item.extensions,["kmv"]);
 assert.deepEqual(item.textPrefixes,[]);
 assert.equal(item.requests.length,1);
 assert.equal(item.requests[0].method,"GET");
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="kumasi-vpn"&&x.remote==="kumasi-vpn"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="kumasi-vpn"));
 const fmt=publicFormats().find(x=>x.suffix==="kmv");
 assert(fmt);assert.equal(fmt.name,"Kumasi VPN 205.0.0");
 assert.deepEqual(fmt.credentialFields,[]);
 const request=suppliedRequests("kumasi-vpn")[0];
 assert.equal(request.method,"GET");
 assert(request.url.startsWith("https://raw.githubusercontent.com/"));
});
