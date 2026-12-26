import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import https from "node:https";
import {EventEmitter} from "node:events";
import {CATALOG_VERSION,SERVER_VPN_METHODS,catalog,iconFor}
  from "../lib/server-vpn-catalog.mjs";
import {SUPPLIED_INTEGRATIONS} from "../lib/supplied-integrations.mjs";
import {publicFormats} from "../lib/file-format-catalog.mjs";
import {publicTextFormats} from "../lib/text-format-catalog.mjs";
import {downloadVpnCatalog,providerIds} from "../lib/server-vpn-provider.mjs";
import {netsparkAes256Encrypt,netsparkAes256Decrypt,
  netsparkSmokerProxy8Request,netsparkSmokerRec4Request}
  from "../lib/netspark-smoker-protocol.mjs";

// CAT 176 (2026-12-26, pending, not deployed): Net Spark x Smoker
// (NetSpark-SocksIP) 15.14.11/131 supplied CONNECTED complete,
// distinct from Net Spark CAT 173; counts apps/cards 236->237,
// formats 363->364 (.spark new, .sip shared), supplied 167->168,
// text 167, CATALOG_VERSION 175->176 once.
test("CAT 176 counts and net-spark-smoker connected entry",()=>{
 assert.equal(CATALOG_VERSION,176);
 assert.equal(SERVER_VPN_METHODS.length,237);
 assert.equal(SUPPLIED_INTEGRATIONS.length,168);
 assert.equal(publicFormats().length,364);
 assert.equal(publicTextFormats().length,168); // +sshtunnel-cloud:// same tanda
 const entry=SUPPLIED_INTEGRATIONS.find(x=>x.id==="net-spark-smoker");
 assert(entry);
 assert.equal(entry.package,"com.newtoolsworks.sockstunnel");
 assert.equal(entry.catalogState,"CONNECTED");
 assert.deepEqual(entry.extensions,["spark","sip"]);
 assert.deepEqual(entry.textPrefixes,[]);
 const card=catalog().apps.find(x=>x.id==="net-spark-smoker");
 assert(card);assert.equal(card.name,"Net Spark × Smoker");
 assert(iconFor("net-spark-smoker").bytes.length);
 assert(providerIds().includes("net-spark-smoker"));
 const spark=publicFormats().find(x=>x.suffix==="spark");
 assert(spark);assert.match(spark.name,/Net Spark/);
 const sip=publicFormats().find(x=>x.suffix==="sip");
 assert.match(sip.name,/SocksIP Tunnel/);assert.match(sip.name,/Net Spark/);
 const old=SUPPLIED_INTEGRATIONS.find(x=>x.id==="net-spark");
 assert.equal(old.package,"com.muslimtunnel.app");
});

test("CAT 176 aes256 envelope and follow-up request derivation",()=>{
 const token="a b+c/d=";
 assert.equal(netsparkAes256Decrypt(netsparkAes256Encrypt("hello")),"hello");
 const proxy=netsparkSmokerProxy8Request(token);
 assert.equal(proxy.url,
  "https://servers.newtoolsworks.com/proxy8.php?i=a+b%2Bc%2Fd%3D");
 const rec4=netsparkSmokerRec4Request(
  netsparkAes256Encrypt("alpha-beta-gamma"));
 assert.equal(rec4.method,"POST");
 const form=new URLSearchParams(rec4.body.toString());
 assert.equal(netsparkAes256Decrypt(form.get("i")),"beta");
 assert.equal(netsparkAes256Decrypt(form.get("lk")),"alpha-gamma");
});

test("CAT 176 broker rides one keep-alive agent ref8+proxy8+rec4",async t=>{
 const old=process.env.CLOUD_SERVER_VPN_ENABLED;
 process.env.CLOUD_SERVER_VPN_ENABLED="true";
 t.after(()=>{if(old===undefined)delete process.env.CLOUD_SERVER_VPN_ENABLED;
  else process.env.CLOUD_SERVER_VPN_ENABLED=old;});
 t.mock.method(dns,"lookup",async()=>[{address:"93.184.216.34",family:4}]);
 const row=["Location:Test","tok en","Port 443",
  netsparkAes256Encrypt("alpha-beta-gamma"),
  "https://servers.newtoolsworks.com/imgs/usa1.jpg",
  netsparkAes256Encrypt("cdn.example"),"ab".repeat(32),
  "TCP,WS,DNS,UDP R","dns.example"];
 const calls=[];
 const request=(url,options,callback)=>{
  const call={url:String(url),options};calls.push(call);
  const req=new EventEmitter();req.destroy=()=>{};
  req.end=body=>{call.body=body;queueMicrotask(()=>{
   const res=new EventEmitter();res.statusCode=200;res.headers={};
   res.resume=()=>{};callback(res);
   const path=new URL(call.url).pathname;
   const payload=path==="/ref8.php"?JSON.stringify([row])
    :path==="/proxy8.php"?"1798302722"
    :netsparkAes256Encrypt(JSON.stringify(["srv.example","secret"]));
   res.emit("data",Buffer.from(payload));res.emit("end");
  });};return req;
 };
 t.mock.method(https,"request",request);
 const bundle=JSON.parse((await downloadVpnCatalog("net-spark-smoker"))
  .toString());
 assert.equal(bundle.kind,"spdecode-netspark-smoker-v1");
 assert.deepEqual(bundle.expirations,[1798302722]);
 assert.equal(bundle.rows.length,1);assert.equal(bundle.rec4.length,1);
 assert.deepEqual(calls.map(c=>new URL(c.url).pathname),
  ["/ref8.php","/proxy8.php","/rec4.php"]);
 // One keep-alive agent object for every leg, pinned lookup present,
 // no Connection: close defeating the IP-bound flow.
 assert(calls[0].options.agent);
 assert.equal(calls[1].options.agent,calls[0].options.agent);
 assert.equal(calls[2].options.agent,calls[0].options.agent);
 assert.equal(calls[0].options.agent.keepAlive,true);
 for(const call of calls){
  assert.equal(typeof call.options.lookup,"function");
  assert.notEqual(call.options.headers.Connection,"close");
  assert.equal(call.options.headers["User-Agent"],"Go-http-client/2.0");
 }
 const form=new URLSearchParams(calls[2].body.toString());
 assert.equal(netsparkAes256Decrypt(form.get("i")),"beta");
 assert.equal(netsparkAes256Decrypt(form.get("lk")),"alpha-gamma");
});
