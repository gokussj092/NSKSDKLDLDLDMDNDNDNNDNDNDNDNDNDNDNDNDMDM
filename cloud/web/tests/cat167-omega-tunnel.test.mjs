import test from "node:test";
import assert from "node:assert/strict";
import {CATALOG_VERSION,SERVER_VPN_METHODS,catalog} from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS,suppliedRequests,suppliedProviderConfigured}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {parseOmegaReference,isOmegaReference,omegaReferenceUrl,importOmegaReference,OMEGA_BUCKET,GOOD_TUNNEL_BUCKET}
 from "../lib/c35-provider.mjs";

// CAT 167 (2026-12-22): Omega Tunnel 1.0/1 supplied CONNECTED;
// CAT 167 merged counts apps 223, formats 355, supplied 148, text 154.
test("CAT 167 counts and omega-tunnel connected entry",()=>{
 assert.equal(CATALOG_VERSION,167);
 assert.equal(SERVER_VPN_METHODS.length,224);
 assert.equal(SUPPLIED_INTEGRATIONS.length,149);
 assert.equal(publicTextFormats().length,155);
 assert.equal(publicFormats().length,355);
 const item=SUPPLIED_INTEGRATIONS.find(x=>x.id==="omega-tunnel");
 assert(item);assert.equal(item.catalogState,"CONNECTED");
 assert.equal(item.package,"com.omega.tunnel");
 assert.equal(item.versionCode,1);assert.equal(item.versionName,"1.0");
 assert.deepEqual(item.extensions,["opdr","arewrssdfsd"]);
 assert.deepEqual(item.textPrefixes,[]);
 assert.equal(item.requests.length,1);
 assert.equal(item.requests[0].method,"GET");
 assert.equal(item.requests[0].url,
  "https://raw.githubusercontent.com/uptechvpn/Omega-Tunnel/refs/heads/main/Omega%20Tunnel");
 assert(SUPPLIED_CATALOG_ITEMS.some(x=>x.id==="omega-tunnel"&&x.remote==="omega-tunnel"));
 assert(SERVER_VPN_METHODS.some(x=>x.id==="omega-tunnel"));
 assert.equal(suppliedProviderConfigured("omega-tunnel",{}),true);
 assert.equal(suppliedRequests("omega-tunnel",{})[0].url,item.requests[0].url);
 for(const suffix of ["opdr","arewrssdfsd"]){
  const format=publicFormats().find(x=>x.suffix===suffix);
  assert(format);assert.equal(format.name,"Good Tunnel VPN / Omega Tunnel 1.0");
  // Shared suffix: password allowed for the Good Tunnel gate, Omega ignores it.
  assert.deepEqual(format.credentialFields,["password"]);
 }
 assert(publicTextFormats().some(x=>x.prefix==="seres://"&&x.suffix==="opdr"&&x.kind==="cloud"));
 assert(catalog().apps.some(x=>x.id==="omega-tunnel"));
});

test("seres:// reference parsing is strict and fixed-bucket",()=>{
 const id="0123456789abcdefghij";
 assert.equal(parseOmegaReference("seres://"+id),id);
 assert.equal(parseOmegaReference("SERES://"+id.toUpperCase()),id);
 assert.equal(isOmegaReference("seres://"+id),true);
 for(const bad of ["seres://short","seres://"+id+"x","seres://"+id+"/extra",
   "https://example.invalid/"+id,"seres://0123456789abc-defghi","",null])
  assert.equal(isOmegaReference(bad),false,String(bad));
 const url=omegaReferenceUrl("seres://"+id);
 assert.equal(url,"https://firebasestorage.googleapis.com/v0/b/"+OMEGA_BUCKET+
  "/o/seres%3A%2F"+id+".arewrssdfsd");
});

test("seres:// import resolves metadata then media inside the broker",async()=>{
 const id="0123456789abcdefghij";
 const calls=[];
 const download=async({url,kind})=>{
  calls.push({url,kind});
  if(!url.includes("alt=media"))
   return Buffer.from(JSON.stringify({bucket:OMEGA_BUCKET,
    name:"seres:/"+id+".arewrssdfsd",downloadTokens:"tok_123,other"}));
  return Buffer.from("synthetic-gcm-container");
 };
 const bytes=await importOmegaReference("seres://"+id,{download});
 assert.equal(bytes.toString(),"synthetic-gcm-container");
 assert.equal(calls.length,2);
 assert(calls.every(c=>c.kind==="omega"));
 assert(calls[1].url.endsWith("?alt=media&token=tok_123"));
 // Shared seres://: a 404 in the Omega bucket falls through to the
 // Good Tunnel bucket (same scheme/object, different app).
 const {ExternalImportError}=await import("../lib/c35-provider.mjs");
 const fallback2=async({url})=>{
  if(url.includes(OMEGA_BUCKET))throw new ExternalImportError("REMOTE_CONFIG_UNAVAILABLE");
  if(!url.includes("alt=media"))
   return Buffer.from(JSON.stringify({bucket:GOOD_TUNNEL_BUCKET,
    name:"seres:/"+id+".arewrssdfsd",downloadTokens:"tok_456"}));
  return Buffer.from("good-gcm-container");
 };
 assert.equal((await importOmegaReference("seres://"+id,{download:fallback2})).toString(),
  "good-gcm-container");
 // Wrong bucket/object metadata fails closed, token never returned.
 await assert.rejects(()=>importOmegaReference("seres://"+id,{download:async()=>
  Buffer.from(JSON.stringify({bucket:"evil.firebasestorage.app",
   name:"seres:/"+id+".arewrssdfsd",downloadTokens:"tok_123"}))}),
  {code:"REMOTE_RESPONSE_INVALID"});
});
