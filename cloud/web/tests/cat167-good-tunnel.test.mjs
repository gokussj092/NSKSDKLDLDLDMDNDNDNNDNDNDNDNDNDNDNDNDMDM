import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests} from "../lib/supplied-integrations.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";

// CAT 167 (2026-12-22, staging, not deployed): Good Tunnel VPN 1.0/1
// supplied CONNECTED; CAT 167 merged counts apps 223, formats 355,
// supplied 148, text 154 (seres:// shared with Omega), CATALOG_VERSION 167.
test("CAT 167 counts and good-tunnel-vpn connected entry",()=>{
 assert.equal(CATALOG_VERSION,167);
 assert.equal(SERVER_VPN_METHODS.length,224);
 assert.equal(SUPPLIED_INTEGRATIONS.length,149);
 assert.equal(publicTextFormats().length,155);
 assert.equal(publicFormats().length,355);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="good-tunnel-vpn");
 assert(item);
 assert.equal(item.package,"com.good.tunnel");
 assert.equal(item.versionCode,1);
 assert.equal(item.catalogState,"CONNECTED");
 assert.deepEqual(item.extensions,["arewrssdfsd","opdr"]);
 assert.deepEqual(item.textPrefixes,[]);
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="good-tunnel-vpn"&&x.remote==="good-tunnel-vpn"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="good-tunnel-vpn"));
 const formats=publicFormats().filter(x=>["arewrssdfsd","opdr"].includes(x.suffix));
 assert.equal(formats.length,2);
 for(const f of formats) assert.deepEqual(f.credentialFields,["password"]);
 const req=suppliedRequests("good-tunnel-vpn",{})[0];
 assert.equal(req.method,"GET");
 assert.match(req.url,/raw\.githubusercontent\.com\/uptechvpn\/Good-tunnel-/);
});
