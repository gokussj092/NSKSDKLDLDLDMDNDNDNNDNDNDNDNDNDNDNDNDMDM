import test from "node:test";
import assert from "node:assert/strict";
import {createCipheriv,randomBytes} from "node:crypto";
import {guruzNextUrl,guruzFamily} from "../lib/guruz-updater.mjs";
import {suppliedRequests} from "../lib/supplied-integrations.mjs";

// CAT 168: Guruz family vendor repo move conf/edd -> ama plus
// url_updater following. Synthetic STGCM3.GT envelope encrypted
// with the public format key from Guruz_Tunnel.py.
const KEY=Buffer.from("de5b89d87680896970f30e4f1a3e79146cbdd8c0b0af4704c362db6430307903","hex");
const MASKS=[30482,14551,22566,null];
const r95=text=>[...text].map((ch,i)=>{
 const unit=ch.charCodeAt(0),mask=MASKS[i%4];
 return String.fromCharCode(mask===null?(~unit)&0xffff:unit^mask);}).join("");
function envelope(document){
 const iv=randomBytes(12);
 const cipher=createCipheriv("aes-256-gcm",KEY,iv);
 cipher.setAAD(Buffer.from("STGCM3.GT."));
 const ct=Buffer.concat([cipher.update(JSON.stringify(document)),cipher.final()]);
 return Buffer.from(`STGCM3.GT.${iv.toString("base64url")}.`+
  Buffer.concat([ct,cipher.getAuthTag()]).toString("base64url"));
}
const AMA="https://raw.githubusercontent.com/guruzgh-ed/ama/refs/heads/main/gt.js";
const NEXT="https://raw.githubusercontent.com/guruzgh-ed/next/refs/heads/main/gt.js";

test("guruz family sources point at ama with followUrlUpdater",()=>{
 for(const [id,file] of [["guruz-tunnel","gt.js"],["guruz-vpn","gv.js"],
                         ["vc-vpn","vc.js"],["tunelguard-vpn","tg.js"]]){
  assert.equal(guruzFamily(id),true);
  const [request]=suppliedRequests(id);
  assert.equal(request.url,
   `https://raw.githubusercontent.com/guruzgh-ed/ama/refs/heads/main/${file}`);
  assert.equal(request.followUrlUpdater,true);
 }
});
test("url_updater is followed only to an exact guruzgh-ed raw URL",()=>{
 assert.equal(guruzNextUrl("guruz-tunnel",
  envelope({version:r95("9.9"),url_updater:r95(NEXT)}),AMA),NEXT);
 // Same URL: nothing to follow.
 assert.equal(guruzNextUrl("guruz-tunnel",
  envelope({url_updater:r95(AMA)}),AMA),null);
 // Foreign host, other file, query and plain garbage: ignored.
 for(const bad of ["https://evil.example/guruzgh-ed/x/refs/heads/main/gt.js",
   "https://raw.githubusercontent.com/guruzgh-ed/x/refs/heads/main/gv.js",
   NEXT+"?x=1","https://raw.githubusercontent.com/other/x/refs/heads/main/gt.js"])
  assert.equal(guruzNextUrl("guruz-tunnel",
   envelope({url_updater:r95(bad)}),AMA),null,bad);
 assert.equal(guruzNextUrl("guruz-tunnel",Buffer.from("synthetic"),AMA),null);
 assert.equal(guruzNextUrl("not-guruz",envelope({url_updater:r95(NEXT)}),AMA),null);
});
