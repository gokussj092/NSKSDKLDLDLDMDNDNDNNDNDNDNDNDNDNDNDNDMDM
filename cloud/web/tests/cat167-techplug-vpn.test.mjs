import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedProviderConfigured}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {parseTechplugCode,techplugConfigured,techplugDeviceKey,
 techplugPackBundle} from "../lib/techplug-protocol.mjs";
import {parseTechplugReference,isTechplugReference}
 from "../lib/c35-provider.mjs";

// CAT 167 same tanda (2026-12-22): +TECHPLUG VPN 1.0.3/4 supplied
// CONNECTED (activation-code account, deterministic device key, live
// 1 assigned profile complete 0 sealed; operator code only in env;
// techplug:// cloud for the user own TPP- code; no file export).
test("CAT 167 counts and techplug-vpn connected entry",()=>{
 assert.equal(CATALOG_VERSION,167);
 assert.equal(SERVER_VPN_METHODS.length,225);
 assert.equal(SUPPLIED_INTEGRATIONS.length,150);
 assert.equal(publicTextFormats().length,157);
 assert.equal(publicFormats().length,355);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="techplug-vpn");
 assert(item);assert.equal(item.catalogState,"CONNECTED");
 assert.equal(item.package,"za.co.techplug.vpn");
 assert.deepEqual(item.extensions,["tpp"]);
 assert.deepEqual(item.textPrefixes,["techplug://"]);
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="techplug-vpn"&&x.remote==="techplug-vpn"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="techplug-vpn"));
 const fmt=publicFormats().find(x=>x.suffix==="tpp");
 assert(fmt);assert.equal(fmt.name,"Generic AES-GCM / PBKDF2"); // shared .tpp suffix
 const text=publicTextFormats().find(x=>x.prefix==="techplug://");
 assert(text);assert.equal(text.kind,"cloud");assert.equal(text.suffix,"tpp");
 // Card is configured only with the operator code in env.
 assert.equal(suppliedProviderConfigured("techplug-vpn",{}),false);
 assert.equal(suppliedProviderConfigured("techplug-vpn",
  {SPDECODE_TECHPLUG_CODE:"TPP-AAAAAAAAAAAAAAAA"}),true);
 assert.equal(techplugConfigured({}),false);
});
test("techplug code parsing and deterministic device key",()=>{
 assert.equal(parseTechplugCode("TPP-AAAAAAAAAAAAAAAA"),"TPP-AAAAAAAAAAAAAAAA");
 assert.equal(parseTechplugCode("techplug://TPP-AAAAAAAAAAAAAAAA"),"TPP-AAAAAAAAAAAAAAAA");
 assert.equal(parseTechplugCode("TPP-short"),null);
 assert.equal(parseTechplugCode("https://example.com"),null);
 assert(isTechplugReference("TPP-AAAAAAAAAAAAAAAA"));
 assert.equal(parseTechplugReference("techplug://TPP-AAAAAAAAAAAAAAAA"),
  "TPP-AAAAAAAAAAAAAAAA");
 const a=techplugDeviceKey("TPP-AAAAAAAAAAAAAAAA").publicKey;
 const b=techplugDeviceKey("TPP-AAAAAAAAAAAAAAAA").publicKey;
 const c=techplugDeviceKey("TPP-BBBBBBBBBBBBBBBB").publicKey;
 assert.equal(a,b);assert.notEqual(a,c);
});
test("techplug bundle carries no code token or lease",()=>{
 const bundle=techplugPackBundle(
  {status:"active",session:{id:"x"}},
  [{id:"p1",name:"P"}],
  [{profile:{id:"p1"},config:{outbounds:[]},lease:"secret"}]);
 const doc=JSON.parse(bundle.toString("utf8"));
 assert.equal(doc.kind,"spdecode-techplug-v1");
 assert.equal(doc.account.session,undefined);
 assert.equal(doc.connects[0].lease,undefined);
 assert(!bundle.toString("utf8").includes("secret"));
});
