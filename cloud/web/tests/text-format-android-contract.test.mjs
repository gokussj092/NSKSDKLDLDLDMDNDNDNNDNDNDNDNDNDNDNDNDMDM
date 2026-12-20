import test from "node:test";
import assert from "node:assert/strict";
import {publicTextFormats,validatePublicTextFormats}
 from "../lib/text-format-catalog.mjs";

// CAT 160 contract guard. Every shipped APK validates the downloaded text
// formats with this exact regex (Android ServerVpnCatalogRepository
// .validateTextFormats, <=1.1.47) and rejects the WHOLE catalog download if
// a single prefix fails. CAT 148/158 registered MKCONFIG::, XTUN:: and
// SIBOVPN_SV1/2/3:: under a widened server regex; once CAT 159 deployed,
// all users were stuck on the old roster with "Download interrupted".
// Do not widen this regex here: widen Android first, ship it, wait until it
// is widespread, and only then re-register such prefixes.
const ANDROID_PREFIX_REGEX =
 /^(?:[A-Za-z0-9][A-Za-z0-9-]{1,62}:\/\/[A-Za-z0-9/_-]*|[A-Za-z0-9][A-Za-z0-9-]{1,62}:|[A-Za-z0-9][A-Za-z0-9-]{1,62}\.)$/;

test("Every shipped text prefix passes the shipped Android validator",()=>{
 const formats=publicTextFormats();
 assert.ok(formats.length>=40);
 for(const item of formats){
  assert.ok(item.prefix.length>=4 && item.prefix.length<=64,item.prefix);
  assert.ok(!/^https?:\/\//i.test(item.prefix),item.prefix);
  assert.ok(ANDROID_PREFIX_REGEX.test(item.prefix),
   `prefix rejected by shipped APKs: ${item.prefix}`);
 }
});

test("Server validator rejects prefixes shipped APKs would reject",()=>{
 const safe=publicTextFormats().slice(0,3).map(x=>({...x}));
 for(const prefix of ["MKCONFIG::","XTUN::","SIBOVPN_SV3::","SIBOVPN_SV2::",
                      "SIBOVPN_SV1::","evil_name:","evil::"]){
  assert.throws(
   ()=>validatePublicTextFormats({schemaVersion:1,formats:[...safe,
     {prefix,name:"Evil",suffix:"evil",kind:"text"}]}),
   prefix);
 }
});
