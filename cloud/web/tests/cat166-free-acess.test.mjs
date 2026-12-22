import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS} from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";

// CAT 166 (2026-12-21): Free Acess 1.0/1157 FILE_ONLY, honest partial SRV3.
test("CAT 166 counts and free-acess file-only entry",()=>{
 assert.equal(CATALOG_VERSION,166);
 assert.equal(SERVER_VPN_METHODS.length,218);
 assert.equal(SUPPLIED_INTEGRATIONS.length,144);
 assert.equal(publicTextFormats().length,153);
 assert.equal(publicFormats().length,352);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="free-acess");
 assert(item);assert.equal(item.catalogState,"FILE_ONLY");
 assert.deepEqual(item.extensions,["skvoid","sksrv"]);
 assert.deepEqual(item.textPrefixes,[]);
 assert(!SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="free-acess"));
 assert(!SERVER_VPN_METHODS.some(x=>x.id==="free-acess"));
});
