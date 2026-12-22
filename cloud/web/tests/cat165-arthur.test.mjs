import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import {EventEmitter} from "node:events";
import {downloadVpnCatalog,providerIds,providerEnabled}
 from "../lib/server-vpn-provider.mjs";
import {CATALOG_VERSION,SERVER_VPN_METHODS,iconFor}
 from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS,SUPPLIED_CATALOG_ITEMS}
 from "../lib/supplied-integrations.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";

// CAT 165 (2026-12-21): ARTHUR VPN 1.15.1/38 free networks complete.
test("CAT 165 counts and arthur-vpn card",t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;
  else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 assert.equal(CATALOG_VERSION,167); // CAT 167 +omega-tunnel
 assert.equal(SERVER_VPN_METHODS.length,225); // +jeph-bf-vpn same tanda
 assert.equal(SUPPLIED_INTEGRATIONS.length,150); // +jeph-bf-vpn same tanda
 assert.equal(publicTextFormats().length,157); // +jpt:// same tanda
 assert(SERVER_VPN_METHODS.some(x=>x.id==="arthur-vpn"));
 assert.equal(SUPPLIED_CATALOG_ITEMS.find(x=>x.id==="arthur-vpn")?.remote,"arthur-vpn");
 assert(providerIds().includes("arthur-vpn"));
 assert.equal(providerEnabled("arthur-vpn"),true);
 assert.equal(iconFor("arthur-vpn").mimeType,"image/png");
});

test("arthur-vpn free download shape (mocked transport)",async t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;
  else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 const calls=[];
 t.mock.method(https,"request",(url,options,callback)=>{
  const req=new EventEmitter();const chunks=[];
  req.write=chunk=>chunks.push(Buffer.from(chunk));
  req.end=chunk=>{
   if(chunk)chunks.push(Buffer.from(chunk));
   const body=Buffer.concat(chunks).toString();
   calls.push({method:options.method,path:url.pathname,body,
    headers:options.headers});
   const payload=url.pathname==="/v1/free"
    ?JSON.stringify({items:[{id:11,label:"MTN synthetic"}]})
    :JSON.stringify({label:"MTN synthetic",tunnel:{
      host:"192.0.2.1",port:"8181",user:"synthetic-user",
      password:"synthetic-pass",host_key:"",payload:"CONNECT synthetic",
      sni:"",proxy_host:"",proxy_port:"0",max_devices:"0"}});
   const res=new EventEmitter();res.statusCode=200;res.headers={};
   callback(res);queueMicrotask(()=>{res.emit("data",Buffer.from(payload));
    res.emit("end");});
  };
  req.destroy=()=>{};req.setTimeout=()=>{};
  return req;
 });
 const bundle=JSON.parse((await downloadVpnCatalog("arthur-vpn")).toString());
 assert.equal(calls.length,2);
 assert.equal(calls[0].method,"GET");assert.equal(calls[0].path,"/v1/free");
 assert.equal(calls[1].method,"POST");
 assert.equal(calls[1].path,"/v1/free/connect");
 assert.deepEqual(JSON.parse(calls[1].body),{id:11});
 assert.equal(bundle.items.length,1);
 assert.equal(bundle.items[0].tunnel.host,"192.0.2.1");
 assert.equal(Object.keys(bundle.items[0].tunnel).length,10);
});
