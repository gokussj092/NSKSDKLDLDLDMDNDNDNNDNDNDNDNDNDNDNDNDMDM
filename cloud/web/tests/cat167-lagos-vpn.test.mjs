import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS,catalog} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests,suppliedProviderConfigured}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {parseLagosReference,isLagosReference,lagosReferenceUrl,importLagosReference,LAGOS_BUCKET,
 parseClickReference,isClickReference,clickReferenceUrl,importClickReference,CLICK_TUNNEL_BUCKET}
 from "../lib/c35-provider.mjs";

// CAT 167 same tanda (2026-12-22): +LAGOS VPN 4.0/4 supplied
// CONNECTED (live v2.2.2 3/17, 248 fields, 0 sealed; .sup shared
// with Click Tunnel, synthetic, real sample missing; sup:// cloud).
// Click Tunnel 1.0/1 already supplied CONNECTED (live revalidated
// v5.2.2 7/21, 0 sealed), not redone; only xfsd:// cloud connected.
// VIBE TUNNEL analysis-only, not catalogued.
// Counts apps 225, formats 355, supplied 150, text 157.
test("CAT 167 counts and lagos-vpn connected entry",()=>{
 assert.equal(CATALOG_VERSION,168);
 assert.equal(SERVER_VPN_METHODS.length,226);
 assert.equal(SUPPLIED_INTEGRATIONS.length,151);
 assert.equal(publicTextFormats().length,157);
 assert.equal(publicFormats().length,355);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="lagos-vpn");
 assert(item);assert.equal(item.catalogState,"CONNECTED");
 assert.equal(item.package,"com.logos.vpn");
 assert.equal(item.versionCode,4);assert.equal(item.versionName,"4.0");
 assert.deepEqual(item.extensions,["sup"]);
 assert.deepEqual(item.textPrefixes,[]);
 assert.equal(item.requests.length,1);
 assert.equal(item.requests[0].method,"GET");
 assert.equal(item.requests[0].url,
  "https://raw.githubusercontent.com/uptechvpn/logosvpn/refs/heads/main/logosvpn");
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="lagos-vpn"&&x.remote==="lagos-vpn"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="lagos-vpn"));
 assert.equal(suppliedProviderConfigured("lagos-vpn",{}),true);
 assert.equal(suppliedRequests("lagos-vpn",{})[0].url,item.requests[0].url);
 const fmt=publicFormats().find(x=>x.suffix==="sup");
 assert(fmt);assert.equal(fmt.name,"LAGOS VPN / Click Tunnel");
 assert.deepEqual(fmt.credentialFields,[]);
 assert(publicTextFormats().some(x=>x.prefix==="sup://"&&x.suffix==="sup"&&x.kind==="cloud"));
 assert(catalog().apps.some(x=>x.id==="lagos-vpn"));
 // Click Tunnel: pre-existing entry, exactly once, cloud now added.
 assert.equal(SUPPLIED_INTEGRATIONS.filter(x=>x.id==="click-tunnel").length,1);
 const click=SUPPLIED_INTEGRATIONS.find(x=>x.id==="click-tunnel");
 assert.equal(click.catalogState,"CONNECTED");
 assert.deepEqual(click.extensions,["sup","wsuiou"]);
 assert(publicTextFormats().some(x=>x.prefix==="xfsd://"&&x.suffix==="wsuiou"&&x.kind==="cloud"));
 assert(!SERVER_VPN_METHODS.some(x=>x.id.includes("vibe")));
});

test("sup:// and xfsd:// reference parsing is strict and fixed-bucket",()=>{
 const id="0123456789abcdefghij";
 assert.equal(parseLagosReference("sup://"+id),id);
 assert.equal(parseLagosReference("SUP://"+id.toUpperCase()),id);
 assert.equal(isLagosReference("sup://"+id),true);
 assert.equal(parseClickReference("xfsd://"+id),id);
 assert.equal(isClickReference("XFSD://"+id.toUpperCase()),true);
 for(const bad of ["sup://short","sup://"+id+"x","sup://"+id+"/extra",
   "https://example.invalid/"+id,"sup://0123456789abc-defghi","",null])
  assert.equal(isLagosReference(bad),false,String(bad));
 for(const bad of ["xfsd://short","xfsd://"+id+"x","xfsd://"+id+"/extra","",null])
  assert.equal(isClickReference(bad),false,String(bad));
 assert.equal(lagosReferenceUrl("sup://"+id),
  "https://firebasestorage.googleapis.com/v0/b/"+LAGOS_BUCKET+
  "/o/sup%3A%2F"+id+".asrewfsf");
 assert.equal(clickReferenceUrl("xfsd://"+id),
  "https://firebasestorage.googleapis.com/v0/b/"+CLICK_TUNNEL_BUCKET+
  "/o/xfsd%3A%2F"+id+".wsuiou");
});

test("sup:// and xfsd:// imports resolve metadata then media in the broker",async()=>{
 const id="0123456789abcdefghij";
 const calls=[];
 const download=async({url,kind})=>{
  calls.push({url,kind});
  if(!url.includes("alt=media")){
   const lagos=url.includes(LAGOS_BUCKET);
   return Buffer.from(JSON.stringify({bucket:lagos?LAGOS_BUCKET:CLICK_TUNNEL_BUCKET,
    name:lagos?"sup:/"+id+".asrewfsf":"xfsd:/"+id+".wsuiou",downloadTokens:"tok_123,other"}));
  }
  return Buffer.from("synthetic-gcm-container");
 };
 assert.equal((await importLagosReference("sup://"+id,{download})).toString(),
  "synthetic-gcm-container");
 assert.equal((await importClickReference("xfsd://"+id,{download})).toString(),
  "synthetic-gcm-container");
 assert.equal(calls.length,4);
 assert.deepEqual(calls.map(c=>c.kind),["lagos","lagos","click","click"]);
 assert(calls[1].url.endsWith("?alt=media&token=tok_123"));
 // Wrong bucket/object metadata fails closed, token never returned.
 await assert.rejects(()=>importLagosReference("sup://"+id,{download:async()=>
  Buffer.from(JSON.stringify({bucket:"evil.firebasestorage.app",
   name:"sup:/"+id+".asrewfsf",downloadTokens:"tok_123"}))}),
  {code:"REMOTE_RESPONSE_INVALID"});
 await assert.rejects(()=>importClickReference("xfsd://"+id,{download:async()=>
  Buffer.from(JSON.stringify({bucket:CLICK_TUNNEL_BUCKET,
   name:"xfsd:/other.wsuiou",downloadTokens:"tok_123"}))}),
  {code:"REMOTE_RESPONSE_INVALID"});
});
