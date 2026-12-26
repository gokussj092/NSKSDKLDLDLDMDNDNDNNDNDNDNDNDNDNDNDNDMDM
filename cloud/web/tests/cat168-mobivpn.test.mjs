import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS,catalog,PARTIAL_CATALOG_IDS}
 from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {PENDING_CATALOGS,catalogDefaultEnabled}
 from "../lib/catalog-provider-policy.mjs";

// CAT 168 (2026-12-22, not deployed): +MobiVPN 0.0.157/157 supplied
// PLAY_INTEGRITY_REQUIRED (mobi:// text v1/v2/v3 complete synthetic,
// live Play Integrity + RSA sealed, forensic DOUBTFUL).
// Guruz Tunnel 21.4/214 repeat (supplied version updated).
// CrissenHz 8.8/88 repeat, 98 sealed partial unchanged.
// B SHIELD NET 2.9/29 exact repeat. ATR TUNNEL not integrated.
// Counts apps 227, formats 356, supplied 152, text 158 (ATR same tanda).
test("CAT 168 counts and mobivpn pending entry",()=>{
 assert.equal(CATALOG_VERSION,176);
 assert.equal(SERVER_VPN_METHODS.length,237);
 assert.equal(SUPPLIED_INTEGRATIONS.length,168);
 assert.equal(publicTextFormats().length,167);
 assert.equal(publicFormats().length,364);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="mobivpn");
 assert(item);assert.equal(item.catalogState,"PLAY_INTEGRITY_REQUIRED");
 assert.equal(item.package,"codes.juanscript.vpn");
 assert.equal(item.versionCode,157);assert.equal(item.versionName,"0.0.157");
 assert.deepEqual(item.extensions,[]);
 assert.deepEqual(item.textPrefixes,["mobi://"]);
 assert.deepEqual(item.requests,[]);
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="mobivpn"&&x.remote===null));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="mobivpn"));
 assert(Object.hasOwn(PENDING_CATALOGS,"mobivpn"));
 assert.equal(catalogDefaultEnabled("mobivpn"),false);
 assert(catalog().apps.some(x=>x.id==="mobivpn"));
 // mobi:// already registered once as JuanScript text.
 assert.equal(publicTextFormats().filter(x=>x.prefix==="mobi://").length,1);
 // Guruz repeat: exactly once, version updated, still connected.
 const guruz=SUPPLIED_INTEGRATIONS.filter(x=>x.id==="guruz-tunnel");
 assert.equal(guruz.length,1);
 assert.equal(guruz[0].versionCode,214);assert.equal(guruz[0].versionName,"21.4");
 assert.equal(guruz[0].catalogState,"CONNECTED");
 // CrissenHz 8.8: field layer deobfuscated CAT 168, complete, one card.
 assert.equal(SERVER_VPN_METHODS.filter(x=>x.id==="crissenhz-servers").length,1);
 assert(!PARTIAL_CATALOG_IDS.includes("crissenhz-servers"));
 // B Shield exact repeat; ATR integrated same tanda (cat168-atr-tunnel).
 assert.equal(SERVER_VPN_METHODS.filter(x=>x.id==="bshield-net").length,1);
 assert.equal(SERVER_VPN_METHODS.filter(x=>x.id==="atr-tunnel").length,1);
 assert.equal(SUPPLIED_INTEGRATIONS.filter(x=>x.id==="atr-tunnel").length,1);
});
