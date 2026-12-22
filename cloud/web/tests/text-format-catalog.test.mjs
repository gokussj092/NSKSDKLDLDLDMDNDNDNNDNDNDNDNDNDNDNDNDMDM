import test from "node:test";
import assert from "node:assert/strict";
import {publicTextFormats,publicOnlineReferenceFormats,validatePublicTextFormats}
 from "../lib/text-format-catalog.mjs";
import {catalog,CATALOG_VERSION} from "../lib/server-vpn-catalog.mjs";
import {androidUpdateHint} from "../lib/whats-new.mjs";

test("Cloud catalog advertises bounded file, text and online reference formats",()=>{
 const formats=publicTextFormats();
 const published=catalog();
 assert.ok(CATALOG_VERSION>=73); // Current file-format catalog floor includes .hexcm
 assert.equal(published.textSchemaVersion,1);
 assert.equal(published.textCount,formats.length);
 assert.deepEqual(published.textFormats,formats);
 assert(formats.length>=40);
 assert(formats.some(x=>x.prefix==="mnrtunneludp://" && x.kind==="cloud"));
 assert(formats.some(x=>x.prefix==="bdnet://"));
 assert(formats.some(x=>x.prefix==="maya://" && x.suffix==="maya" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="pmtunnellite://" && x.suffix==="pmtunnel" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="rmplite://" && x.suffix==="rmplite" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="wyst://" && x.suffix==="wyst" && x.name==="Ways Tunnel" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="bshieldnet://" && x.suffix==="bshield" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="bshield://" && x.suffix==="bshield" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="v2rayng://" && x.suffix==="txtunnel" && x.name==="Tx Tunnel" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="hccloud://" && x.suffix==="hc" && x.kind==="cloud"));
 for(const prefix of ["xhypher://","xhyphertunnelpro://"])
   assert(formats.some(x=>x.prefix===prefix && x.suffix==="xhypher" && x.kind==="text"));
 assert(formats.some(x=>x.prefix==="npvt-vless://"));
for(const prefix of ["1ftunnel://c/","1FTC:","1FTNL:"])
  assert(formats.some(x=>x.prefix===prefix && x.suffix==="1ftnl" && x.kind==="text"));
for(const prefix of ["nm-dns://","nm-vless://","nm-vmess://","nm-trojan://","nm-socks://","nm-ss://","nm-ssr://","nm-ssh://","nm-wireguard://","nm-trojan-go://","nm-xray-json://"])
  assert(formats.some(x=>x.prefix===prefix && x.kind==="text"));
 for(const prefix of ["dark://","darktunnel://","dtunnel://","dt://"])
   assert(formats.some(x=>x.prefix===prefix && x.suffix==="dark" &&
     x.name==="Dark Tunnel" && x.kind==="text"));
 assert(formats.every(x=>!("url" in x)&&!("route" in x)&&!("key" in x)));
 assert.equal(new Set(formats.map(x=>x.prefix.toLowerCase())).size,formats.length);
 assert(formats.some(x=>x.prefix==="nad://" && x.suffix==="nad" && x.name==="NadiaVPN" && x.kind==="text"));
 for(const prefix of ["arjienx://","custom://","dnstt://","slipstream://"])
   assert(formats.some(x=>x.prefix===prefix && x.suffix==="cst" && x.name==="Custom 1.4" && x.kind==="text"));
 assert.equal(published.formats.length,355); // CAT 167: +opdr/+arewrssdfsd (Good/Omega shared) +kmv // CAT 165: +jpt; CAT 164 same tanda: +ayaz/+bagrani (351 formats; earlier +stm/+exotictunnelplus)
 assert(published.formats.some(x=>x.suffix==="luluv2ray"&&x.name==="LU LU V2RAY VPN 1.0.12"));
 assert(published.formats.some(x=>x.suffix==="sv"&&x.name==="SiboVPN 2.0.7"));
 assert(formats.some(x=>x.prefix==="luluv2raytweak://"&&x.kind==="text"));
 // CAT 160: double-colon/underscore prefixes break catalog download on every
 // shipped APK (Android validator); they must stay unregistered for now.
 for(const prefix of ["MKCONFIG::","XTUN::","SIBOVPN_SV3::","SIBOVPN_SV2::","SIBOVPN_SV1::"])
  assert(!formats.some(x=>x.prefix===prefix),prefix);
 assert(formats.some(x=>x.prefix==="sibovpn://cloud/"&&x.suffix==="sv"&&x.kind==="cloud"));
 // CAT 161: Kays VPN .kvpn file + kvpn1: text (single colon, passes
 // the shipped Android validator regex).
 assert(published.formats.some(x=>x.suffix==="kvpn"&&x.name==="Kays VPN 0.1.67"));
 assert(formats.some(x=>x.prefix==="kvpn1:"&&x.suffix==="kvpn"&&x.kind==="text"));
 // CAT 164: shared VTunnel vt://vtunnel:// text (registered once).
 for(const prefix of ["vt://","vtunnel://"])
  assert(formats.some(x=>x.prefix===prefix&&x.suffix==="vt"&&x.kind==="text"));
 assert.equal(formats.length,155); // CAT 167: +seres:// cloud // CAT 165: +jpt://; CAT 164: +stm://, same tanda +exotictunnelplus://
 assert(published.formats.some(x=>x.suffix==="sshtun"&&x.name==="SSH Tunnel 4.7"));
 assert(published.formats.some(x=>x.suffix==="vdns"&&x.name==="V2Ray DNS 2.3.0"));
 // Shipped APKs (<=1.1.40) reject the whole catalog if this array holds
 // anything beyond the two HTTP Custom references (CAT 118 regression).
 assert.deepEqual(publicOnlineReferenceFormats(),[
  {prefix:"https://cloudvpn.mrfrankofc.com/",name:"HTTP Custom Cloud",suffix:"hc",kind:"cloud"},
  {prefix:"https://link.playsmarty.uk/",name:"HTTP Custom Cloud",suffix:"hc",kind:"cloud"},
 ]);
 // OneSSH cloud is advertised only through explicit text forms.
 for(const prefix of ["onessh-cloud://","onessh://cloud/"])
  assert(formats.some(x=>x.prefix===prefix && x.suffix==="onessh" && x.kind==="cloud"));
});

test("Untrusted catalog cannot select worker modules, URLs, scripts or duplicate prefixes",()=>{
 const safe=publicTextFormats().slice(0,3).map(x=>({...x}));
 for(const malicious of [
  {prefix:"https://attacker.invalid/",name:"Evil",suffix:"evil",kind:"cloud"},
  {prefix:"../evil",name:"Evil",suffix:"evil",kind:"cloud"},
  {prefix:"../evil/",name:"Evil",suffix:"evil",kind:"text"},
  {prefix:"evil://../secret",name:"Evil",suffix:"evil",kind:"text"},
  {prefix:"evil.com",name:"Evil",suffix:"evil",kind:"text"},
  {prefix:"evil://a.b",name:"Evil",suffix:"evil",kind:"cloud"},
  {...safe[0],worker:"../secrets.py"},
  {...safe[0],prefix:safe[1].prefix},
  {...safe[0],kind:"network"},
 ]) {
  assert.throws(()=>validatePublicTextFormats({schemaVersion:1,formats:[...safe,malicious]}));
 }
});

test("App-update hint has no arbitrary link or release when not configured",()=>{
 assert.equal(androidUpdateHint({}),null);
 assert.deepEqual(androidUpdateHint({
  CLOUD_ANDROID_LATEST_VERSION_CODE:"31",
  CLOUD_ANDROID_LATEST_VERSION_NAME:"1.1.20",
 }),{versionCode:31,versionName:"1.1.20"});
 for(const code of ["-1","31.0","00031","1000000000"])assert.throws(()=>
  androidUpdateHint({CLOUD_ANDROID_LATEST_VERSION_CODE:code,
   CLOUD_ANDROID_LATEST_VERSION_NAME:"1.1.20"}));
 assert.throws(()=>androidUpdateHint({
  CLOUD_ANDROID_LATEST_VERSION_CODE:"31",
  CLOUD_ANDROID_LATEST_VERSION_NAME:"https://example.com"}));
});
