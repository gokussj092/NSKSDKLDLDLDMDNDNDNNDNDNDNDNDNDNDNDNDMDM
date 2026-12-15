import {test} from "node:test";
import assert from "node:assert/strict";
import {PROMO_STRINGS,SUPPORTED_LANGS,RTL_LANGS,detectLang} from "../app/public/promo-i18n.js";

test("promo covers the 36 app languages with complete strings",()=>{
 assert.equal(SUPPORTED_LANGS.length,36);
 const reference=Object.keys(PROMO_STRINGS.en).sort();
 for(const {tag,name} of SUPPORTED_LANGS){
  assert.ok(name,tag+" native name");
  const strings=PROMO_STRINGS[tag];
  assert.ok(strings,tag+" missing");
  assert.deepEqual(Object.keys(strings).sort(),reference,tag+" keys");
  assert.equal(strings.stats.length,4,tag+" stats");
  assert.equal(strings.fields.length,8,tag+" fields");
  assert.equal(strings.features.length,9,tag+" features");
  assert.equal(strings.steps.length,3,tag+" steps");
  assert.equal(strings.faq.length,6,tag+" faq");
  for(const pair of [...strings.features,...strings.steps,...strings.faq]){
   assert.equal(pair.length,2,tag+" pair");
   assert.ok(pair[0]&&pair[1],tag+" empty pair");
  }
 }
});

test("browser language detection maps to supported tags",()=>{
 assert.equal(detectLang(["es-MX","en"]),"es");
 assert.equal(detectLang(["pt-PT"]),"pt-BR");
 assert.equal(detectLang(["zh-TW"]),"zh-CN");
 assert.equal(detectLang(["in-ID"]),"id");
 assert.equal(detectLang(["fil-PH"]),"tl");
 assert.equal(detectLang(["ar-EG"]),"ar");
 assert.equal(detectLang(["xx-YY"]),"en");
 assert.equal(detectLang([]),"en");
 assert.ok(RTL_LANGS.has("ar")&&RTL_LANGS.has("fa")&&RTL_LANGS.has("ur"));
});
