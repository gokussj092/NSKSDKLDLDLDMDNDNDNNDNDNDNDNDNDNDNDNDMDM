import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {POST} from '../app/api/v1/server-vpn/catalog/route.js';
import {iconFor} from '../lib/server-vpn-catalog.mjs';
import {sealCatalog} from '../lib/catalog-envelope.mjs';
const request=(bundle,body='{"knownVersion":0}')=>new Request('https://test.invalid/api/v1/server-vpn/catalog',{method:'POST',
 headers:{'content-type':'application/json',...(bundle?{'x-spdecode-catalog-bundle':'1'}:{})},body});
test('one catalog response includes original icons and the legacy response stays compatible',async()=>{
 const response=await POST(request(true));assert.equal(response.status,200);const doc=await response.json();
 assert(doc.apps.length>50);assert.equal(doc.iconBundle.count,doc.apps.length);assert.equal(doc.iconBundle.totalCount,doc.apps.length);assert.equal(doc.iconBundle.icons.length,doc.apps.length);
 for(const app of doc.apps){const icon=doc.iconBundle.icons.find(i=>i.id===app.id);assert(icon);
  const bytes=Buffer.from(icon.contentBase64,'base64');assert.equal(createHash('sha256').update(bytes).digest('hex'),app.iconSha256);
  assert.deepEqual(bytes,iconFor(app.id).bytes);
 }
 const legacy=await POST(request(false));assert.equal(Object.hasOwn(await legacy.json(),'iconBundle'),false);
});
test('bundled catalogs above the old 4 MiB limit are accepted; icons keep their separate bound',()=>{
 const key=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({format:'der',type:'spki'}).toString('base64url');
 const doc={data:'a'.repeat(5*1024*1024)};
 assert(sealCatalog(doc,key,'catalog').plainBytes>4*1024*1024);
 assert.throws(()=>sealCatalog(doc,key,'icon'));
});
test('knownIconSha256 returns only the missing icons; count sent, totalCount full',async()=>{
 const full=await (await POST(request(true))).json();
 const hashes=[...new Set(full.apps.map(app=>app.iconSha256))];
 const missing=full.apps[0];
 const known=hashes.filter(hash=>hash!==missing.iconSha256);
 const body=JSON.stringify({knownVersion:0,knownIconSha256:known});
 const response=await POST(request(true,body));assert.equal(response.status,200);
 const doc=await response.json();
 assert.equal(doc.iconBundle.totalCount,doc.apps.length);
 assert.equal(doc.iconBundle.count,doc.iconBundle.icons.length);
 assert(doc.iconBundle.count<doc.apps.length);
 for(const icon of doc.iconBundle.icons){
  assert.equal(known.includes(icon.sha256),false);
  assert.equal(createHash('sha256').update(Buffer.from(icon.contentBase64,'base64')).digest('hex'),icon.sha256);
 }
 assert(doc.iconBundle.icons.some(icon=>icon.id===missing.id));
 const none=await (await POST(request(true,
  JSON.stringify({knownVersion:0,knownIconSha256:hashes})))).json();
 assert.equal(none.iconBundle.count,0);assert.deepEqual(none.iconBundle.icons,[]);
 assert.equal(none.iconBundle.totalCount,none.apps.length);
});
test('knownIconSha256 schema stays strict',async()=>{
 for(const knownIconSha256 of [['XYZ'],['a'.repeat(63)],'nope',Array(501).fill('a'.repeat(64)),[42]]){
  const response=await POST(request(true,JSON.stringify({knownVersion:0,knownIconSha256})));
  assert.equal(response.status,400);
 }
 const unknown=await POST(request(true,'{"knownVersion":0,"other":1}'));
 assert.equal(unknown.status,400);
});
