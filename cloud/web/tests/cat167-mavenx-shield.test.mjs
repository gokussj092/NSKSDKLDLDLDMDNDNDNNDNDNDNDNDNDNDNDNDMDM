import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests,suppliedProviderConfigured}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";

// CAT 167 (2026-12-22, staging, not deployed): MavenX Shield
// 2.0.17/47 supplied CONNECTED; CAT 167 merged counts apps 223,
// supplied 148, formats 355, text 154, CATALOG_VERSION 167.
test("CAT 167 counts and mavenx-shield connected entry",()=>{
 assert.equal(CATALOG_VERSION,167);
 assert.equal(SERVER_VPN_METHODS.length,224);
 assert.equal(SUPPLIED_INTEGRATIONS.length,149);
 assert.equal(publicTextFormats().length,155);
 assert.equal(publicFormats().length,355);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="mavenx-shield");
 assert(item);assert.equal(item.catalogState,"CONNECTED");
 assert.equal(item.package,"com.mavenx.eaxeg");
 assert.equal(item.versionCode,47);assert.equal(item.versionName,"2.0.17");
 assert.deepEqual(item.extensions,[]);
 assert.deepEqual(item.textPrefixes,[]);
 assert.equal(item.requests.length,1);
 assert.equal(item.requests[0].method,"GET");
 assert.equal(item.requests[0].url,
  "https://invent.kde.org/-/snippets/3542/raw/master/shield");
 assert.deepEqual(item.requests[0].headers,{});
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="mavenx-shield"&&x.remote==="mavenx-shield"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="mavenx-shield"));
 assert.equal(suppliedProviderConfigured("mavenx-shield",{}),true);
 const request=suppliedRequests("mavenx-shield",{})[0];
 assert.equal(request.url,item.requests[0].url);
 assert.equal(request.method,"GET");assert.equal(request.body,null);
});
