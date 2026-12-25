import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,rm,readFile,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {updateDisplayVersion,providerOverview,updateProvider,displayLabel} from "../lib/c12-provider-controls.mjs";
import {CATALOG_VERSION} from "../lib/server-vpn-catalog.mjs";
test("editorial edition is explicit, monotonic, persisted and independent of high sync revision",async t=>{
 const root=await mkdtemp(join(tmpdir(),"catalog-edition-"));t.after(()=>rm(root,{recursive:true,force:true}));
 const env={CLOUD_API_ENABLED:"true",CLOUD_SERVER_VPN_ENABLED:"true",CLOUD_SERVER_VPN_CATALOG_VERSION:"215686715"};
 // No edition set yet: the short release label is served, never null
 // (app 1.1.52/1.1.53 fell back to the long sync revision as CAT).
 assert.equal((await providerOverview(env,{root})).displayVersion,String(CATALOG_VERSION));
 await updateProvider("xxpicore-tunnel",false,env,{root});const old=await providerOverview(env,{root});
 const edition=await updateDisplayVersion(13,env,{root});assert.equal(edition.displayVersion,"13");assert(edition.catalogVersion>old.catalogVersion);
 assert.equal(edition.providers.find(x=>x.id==="xxpicore-tunnel").enabled,false);
 await assert.rejects(()=>updateDisplayVersion(12,env,{root}),/DISPLAY_VERSION_ROLLBACK/);
 assert.equal((await updateDisplayVersion(13,env,{root})).catalogVersion,edition.catalogVersion);
 const saved=await readFile(join(root,"switches.json"));
 await assert.rejects(()=>updateDisplayVersion(14,env,{root,prepare:async()=>{throw Error("publication failed");}}),/publication failed/);
 assert.deepEqual(await readFile(join(root,"switches.json")),saved);
 const final=await updateDisplayVersion(14,env,{root,prepare:async state=>assert.equal(state.displayVersion,14)});
 assert.equal(final.displayVersion,"14");assert(final.catalogVersion>edition.catalogVersion);
});

test("long sync revision is never served as the display edition",async t=>{
 const root=await mkdtemp(join(tmpdir(),"catalog-edition-"));t.after(()=>rm(root,{recursive:true,force:true}));
 const env={CLOUD_API_ENABLED:"true",CLOUD_SERVER_VPN_ENABLED:"true"};
 // Stored state from production shape: revision 216083341, and the
 // same number mistakenly persisted as the edition.
 await writeFile(join(root,"switches.json"),
   JSON.stringify({version:216083341,disabled:[],displayVersion:216083341})+"\n");
 const overview=await providerOverview(env,{root});
 assert.equal(overview.catalogVersion,216083341);
 assert.equal(overview.displayVersion,String(CATALOG_VERSION));
 assert.equal(displayLabel({version:216083341}),String(CATALOG_VERSION));
 assert.equal(displayLabel({version:216083341,displayVersion:170}),"170");
 // The mistaken stored edition does not block setting the real one,
 // and a revision-sized edition is refused outright.
 await assert.rejects(()=>updateDisplayVersion(216083341,env,{root}),/INVALID_DISPLAY_VERSION/);
 const fixed=await updateDisplayVersion(CATALOG_VERSION,env,{root});
 assert.equal(fixed.displayVersion,String(CATALOG_VERSION));
 assert(fixed.catalogVersion>216083341);
});
