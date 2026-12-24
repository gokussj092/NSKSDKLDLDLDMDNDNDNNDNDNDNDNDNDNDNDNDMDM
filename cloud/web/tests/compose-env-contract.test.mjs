import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

// Compose env passthrough contract (2026-12-19 production incident).
// Provider secrets live only in the protected VPS env file, but the web
// container receives ONLY the variables explicitly listed under
// services.web.environment in cloud/compose.yaml. CAT 146-154 integrations
// added secretHeader env names to supplied-integrations.json (and fixed
// providers read env names in server-vpn-provider.mjs) without adding the
// compose passthrough, so the tokens installed on the host never reached
// the container: cloud-custom, noypi-vpn, ut-loop-lite-vpn,
// hum-tunnel-plus and rh-secure-lite showed "Not enabled in catalog", and
// conecta-http / dtunnel-vpn failed REMOTE_NOT_CONFIGURED when opened.
// Offline integration tests download live catalogs directly and never go
// through compose, so only this contract catches the drift. Every env name
// a catalog provider can read must be passed through to the web service.
const read=(rel)=>readFileSync(new URL(rel,import.meta.url),"utf8");

function requiredEnvNames(){
 const names=new Set();
 const supplied=JSON.parse(read("../content/supplied-integrations.json"));
 for(const app of supplied.apps??[]){
  for(const request of app.requests??[]){
   const env=request.secretHeader?.env??request.secretQuery?.env;
   if(env)names.add(env);
  }
 }
 // Fixed (non-supplied) providers and protocol helpers that read provider
 // secrets/IDs from process.env.
 for(const rel of ["../lib/server-vpn-provider.mjs",
                   "../lib/supplied-integrations.mjs",
                   "../lib/alfaisal-protocol.mjs",
                   "../lib/halcon-protocol.mjs",
                   "../lib/kays-protocol.mjs",
                   "../lib/free-acess-protocol.mjs",
                   "../lib/http-conexion-hxc3.mjs"]){
  for(const match of read(rel).matchAll(/\bSPDECODE_[A-Z0-9_]+\b/g)){
   names.add(match[0]);
  }
 }
 return [...names].sort();
}

function webEnvironmentBlock(){
 const compose=read("../../compose.yaml");
 const webStart=compose.indexOf("\n  web:\n");
 assert.ok(webStart>=0,"cloud/compose.yaml: web service not found");
 const rest=compose.slice(webStart);
 const nextService=rest.slice(1).search(/\n  [a-z0-9][a-z0-9-]*:\n/);
 return nextService>=0?rest.slice(0,nextService+1):rest;
}

function serviceEnvironmentBlock(service){
 const compose=read("../../compose.yaml");
 const start=compose.indexOf(`\n  ${service}:\n`);
 assert.ok(start>=0,`cloud/compose.yaml: ${service} service not found`);
 const rest=compose.slice(start);
 const nextService=rest.slice(1).search(/\n  [a-z0-9][a-z0-9-]*:\n/);
 return nextService>=0?rest.slice(0,nextService+1):rest;
}

test("Kays file/text secrets are passed through in compose decoder-worker",()=>{
 // CAT 161: the offline worker needs the local/boot secrets for
 // .kvpn/kvpn1: routes; the engine forwards them only to Kays
 // decoder children. Missing passthrough would silently partial
 // every server-key file in production.
 const worker=serviceEnvironmentBlock("decoder-worker");
 for(const name of ["SPDECODE_KAYS_LOCAL_SECRET","SPDECODE_KAYS_BOOT_KEYS"]){
  assert.ok(new RegExp(`^\\s+${name}: \\$\\{${name}:-\\}\\s*$`,"m").test(worker),
   `${name} missing from cloud/compose.yaml decoder-worker environment`);
 }
});

test("SSH T PROJECT text/bundle keys are passed through in compose decoder-worker",()=>{
 // CAT 164: the offline worker needs the VTunnel text key for the
 // shared vt://vtunnel:// route; missing passthrough would fail
 // every SSH T PROJECT share blob in production.
 const worker=serviceEnvironmentBlock("decoder-worker");
 for(const name of ["SPDECODE_SSHTPROJECT_TEXT_KEY_B64","SPDECODE_SSHTPROJECT_BUNDLE_KEY_B64"]){
  assert.ok(new RegExp(`^\\s+${name}: \\$\\{${name}:-\\}\\s*$`,"m").test(worker),
   `${name} missing from cloud/compose.yaml decoder-worker environment`);
 }
});

test("Every catalog provider env name is passed through in compose web",()=>{
 const required=requiredEnvNames();
 assert.ok(required.length>=10,`expected provider env names, got ${required}`);
 const web=webEnvironmentBlock();
 const missing=required.filter((name)=>
  !new RegExp(`^\\s+${name}: \\$\\{${name}:-\\}\\s*$`,"m").test(web));
 assert.deepEqual(missing,[],
  `env names missing from cloud/compose.yaml web environment `+
  `(installed on VPS host but never reach the container): ${missing.join(", ")}`);
});
