/** One-request differential catalog (op 10 extension, opt-in).
 *
 * Legacy op 10 (no `differential` field), op 19 (manifest) and op 20
 * (chunk) are byte-for-byte unchanged. A client that sends
 *   differential:{version:1,sectionHashes:{...},appHashes:{id:hash,...}}
 * plus the existing knownIconSha256 list receives, in ONE response, only
 * what it is missing: changed sections, changed app entries, removed app
 * ids and missing icons — or {unchanged:true} when every hash matches.
 *
 * Hashes are opaque server-issued tokens: the client stores the
 * sectionHashes/appHashes from the previous differential response and
 * echoes them back; it never computes them. First differential request
 * sends empty maps and receives the full set plus all hashes.
 */
import {createHash} from "node:crypto";

export const DIFFERENTIAL_SECTIONS=Object.freeze(
  ["formats","textFormats","onlineReferenceFormats","compatibleExports"]);
const HASH=/^[0-9a-f]{64}$/;
const APP_ID=/^[a-z0-9][a-z0-9-]{0,47}$/;
export const sectionHash=value=>createHash("sha256")
  .update(JSON.stringify(value??null)).digest("hex");

/** Strict shape check; returns the normalized input or null. */
export function validDifferential(value){
  if(!value||typeof value!=="object"||Array.isArray(value))return null;
  if(Object.keys(value).some(k=>!["version","sectionHashes","appHashes"].includes(k))||
     value.version!==1)return null;
  const sections=value.sectionHashes??{},apps=value.appHashes??{};
  if(!sections||typeof sections!=="object"||Array.isArray(sections)||
     Object.keys(sections).some(k=>!DIFFERENTIAL_SECTIONS.includes(k))||
     Object.values(sections).some(h=>typeof h!=="string"||!HASH.test(h)))return null;
  if(!apps||typeof apps!=="object"||Array.isArray(apps)||
     Object.keys(apps).length>500||
     Object.entries(apps).some(([id,h])=>!APP_ID.test(id)||
       typeof h!=="string"||!HASH.test(h)))return null;
  return {version:1,sectionHashes:sections,appHashes:apps};
}

/**
 * Build the differential reply from the full catalog result.
 * `full` is exactly what legacy op 10 would return (apps, formats, ...,
 * optional compatibleExports/displayVersion/iconBundle already filtered
 * to missing icons by the caller). Only missing/changed parts are kept.
 */
export function differentialCatalog(full,input){
  const sectionHashes={},unchangedSections=[],changed={};
  for(const name of DIFFERENTIAL_SECTIONS){
    const value=Object.hasOwn(full,name)?full[name]:null;
    sectionHashes[name]=sectionHash(value);
    if(input.sectionHashes[name]===sectionHashes[name])unchangedSections.push(name);
    else changed[name]=value; // may be null: client must drop its copy
  }
  const changedApps=[],appHashes={},currentIds=new Set();
  for(const app of full.apps){
    currentIds.add(app.id);
    const hash=sectionHash(app);
    if(input.appHashes[app.id]!==hash){changedApps.push(app);appHashes[app.id]=hash;}
  }
  const removedAppIds=Object.keys(input.appHashes).filter(id=>!currentIds.has(id));
  const icons=full.iconBundle?.icons??[];
  const unchanged=changedApps.length===0&&removedAppIds.length===0&&
    unchangedSections.length===DIFFERENTIAL_SECTIONS.length&&icons.length===0;
  const reply={
    apiVersion:"v1",
    catalogVersion:full.catalogVersion,
    ...(full.displayVersion!==undefined?{displayVersion:full.displayVersion}:{}),
    recheckAfterSeconds:full.recheckAfterSeconds,
    unchanged,
    // Small scalars the client needs to reconstruct its stored catalog.
    formatsSchemaVersion:full.formatsSchemaVersion,
    formatDetection:full.formatDetection,
    formatCount:full.formatCount,
    textSchemaVersion:full.textSchemaVersion,
    textCount:full.textCount,
    onlineReferencesSchemaVersion:full.onlineReferencesSchemaVersion,
    onlineReferenceCount:full.onlineReferenceCount,
    differential:{version:1,sectionHashes,unchangedSections,
      changedApps,appHashes,removedAppIds,totalApps:full.apps.length,
      appOrder:full.apps.map(app=>app.id)},
    ...changed,
  };
  if(full.iconBundle)reply.iconBundle=full.iconBundle;
  return reply;
}
