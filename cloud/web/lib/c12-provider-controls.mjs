/** Persistent, operator-controlled provider availability.
 * Store ONLY fixed provider IDs, explicit operator switches and a monotonic
 * catalog version in the dedicated isolated Docker volume. Never store URLs,
 * passwords, decoded payloads, device identifiers or admin sessions here.
 */
import {readFile,open,rename,unlink,access,stat} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID,createHash} from "node:crypto";
import {providerIds,providerEnabled} from "./server-vpn-provider.mjs";
import {ehiConfigured,nurConfigured,hexCustomConfigured} from "./c35-provider.mjs";
import {activeCatalogVersion,catalog,CATALOG_VERSION,SERVER_VPN_METHODS} from "./server-vpn-catalog.mjs";
import {SUPPLIED_CATALOG_ITEMS} from "./supplied-integrations.mjs";
import {PENDING_CATALOGS,catalogDefaultEnabled} from "./catalog-provider-policy.mjs";
import {cachedReadFile,invalidateFileCache} from "./file-cache.mjs";

const ROOT="/app/provider-control";
const BROKER_IDS=new Set(["ehi-cloud","hc-cloud","hexcustom-cloud","vex-cloud","onessh-cloud","sshtunnel-cloud","nur-tunnel",...providerIds()]);
const IDS=Object.freeze([...new Set([...BROKER_IDS,...SERVER_VPN_METHODS.map(x=>x.id)])]);
export const PUBLIC_PROVIDER_IDS=IDS;
const LABELS=Object.freeze({
  ...Object.fromEntries(SERVER_VPN_METHODS.map(({id,name})=>[id,name])),
  ...Object.fromEntries(SUPPLIED_CATALOG_ITEMS.map(({id,name})=>[id,name])),
  "xxpicore-tunnel":"XXPICore Tunnel",
  "catnet-vpn":"CATNET VPN",
  "litron-vpn":"LITRON VPN",
  "thailand-vpn":"Thailand VPN",
  "kham-vpn":"KHAM VPN",
  "opentunnel-ssh":"OpenTunnel · Servidores SSH",
  "md-proxy-vpn":"MD PROXY VPN",
  "litron-pro-vpn":"Litron Pro VPN",
  "speigo-vpn-configs":"SpeiGo VPN · Configuraciones",
  "speigo-vpn-ssh":"SpeiGo VPN · Usuarios SSH",
  "genis-vpn":"Genis VPN",
  "speicers-turbo-vpn":"Speicers`Turbo VPN",
  "http-conexion":"HTTP Conexión",
  "namo-vpn":"NAMO VPN",
  "fnf-tunnel-bd":"FNF TUNNEL BD",
  "alsaher-vip":"ALSAHER VIP",
  "halcon-r-net":"HALCON RAMOS Conectividad",
  "ha-tunnel-plus":"HA Tunnel Plus",
  "ultra-tunnel":"Ultra Tunnel",
  "mm-tunnel":"MM Tunnel",
  "zig-tunnel":"ZiG Tunnel",
  "enaa-tunnel":"Enaa Tunnel",
  "alfaisal-tunnel-plus":"ALFAISAL Tunnel+",
  "izph-vpn-pro":"IZPH VPN PRO",
  "vip-snipher-pro":"VIP Snipher Pro",
  "netcol-vpn":"Netcol VPN",
  "wolf-custom-vpn":"Wolf Custom VPN",
  "jyfast-vpn-ultra":"JyFast VPN Ultra",
  "tunneldoom-vpn":"TunnelDOOM VPN",
  "mtm-tunnel-lite":"MTM Tunnel Lite",
  "mnr-tunnel-plus":"MNR TUNNEL PLUS",
  "bd-net-vpn":"BD NET VPN",
  "aura-net-vpn":"Aura Net VPN",
  "apna-vpn":"APNA VPN",
  "any-vpn":"ANY VPN",
  "speicers-pro-vpn":"Speicers Pro VPN",
  "tx-tunnel":"Tx Tunnel",
  "abowaged-vpn":"AboWaged VPN",
  "7net-vpn":"7NET VPN",
  "xhypher-tunnel-pro":"Xhypher Tunnel Pro",
  "turbomx-vpn":"TurboMX VPN",
  "superflash-vpn":"SuperFlash VPN",
  "rmp-tunnel-pro":"RMP TUNNEL PRO",
  "rjc-tunnel-pro":"RJC TUNNEL PRO",
  "onspace-vpn":"OnSpace VPN",
  "mx-tunnel-pro":"Mx Tunnel PRO",
  "megatunnel":"MegaTunnel",
  "http-internet-infinito":"HTTP Internet Infinito",
  "freedom-vpn":"FreedomVPN",
  "focus-vpn-cloud":"Focus VPN Cloud",
  "v2ray-tunnel-plus":"V2ray Tunnel Plus",
  "ehi-cloud":"HTTP Injector Cloud",
  "hc-cloud":"HTTP Custom Cloud",
  "hexcustom-cloud":"Hex Custom Cloud",
  "vex-cloud":"Vex Tunnel Cloud",
  "onessh-cloud":"OneSSH Cloud",
  "sshtunnel-cloud":"SSH Tunnel Cloud",
  "nur-tunnel":"Servidores VPN",
  "http-wakko":"HTTP Wakko",
  "http-socketclay":"HTTP SocketClay",
  "tunneltweak":"Tunneltweak",
  "http-jireh":"HTTP Jireh",
  "http-fenixvpn":"HTTP FenixVPN",
  "austroplus-vpn":"AustroPlus VPN",
  "ac-tunnel-vpn":"AC TUNNEL VPN",
  "24clan-green":"24clan VPN Green",
  "hx-tunnel":"HX Tunnel VPN",
  "mkk-hyper":"MKK Hyper VPN",
  "ksh-vpn":"KSH VPN",
  "my-tunnel-proxy":"My Tunnel Proxy",
  "robust-tunnel":"Robust Tunnel VPN",
  "trv-tunnel":"TRV TUNNEL",
  "4u-tunnel-lite":"4U TUNNEL LITE",
});
const METHOD_IDS=new Set(SERVER_VPN_METHODS.map(item=>item.id));
const MAX_METHOD_REVISION=1_000_000;
const empty=()=>({version:0,disabled:[],enabled:[],methodRevisions:{},maintenance:[]});
const methodRevision=(state,id)=>state.methodRevisions?.[id]??0;
const methodMaintenance=(state,id)=>state.maintenance?.includes(id)??false;
const methodStatuses=state=>SERVER_VPN_METHODS.map(({id,name})=>({
  id,name,methodRevision:methodRevision(state,id),maintenance:methodMaintenance(state,id),
}));
let rosterFingerprint=null;
// Include the release floor so enabling a previously visible offline card also
// invalidates cached availability, even when IDs/names/icons do not change.
// The version only advances for a changed deployment's actual catalog metadata.
function catalogFingerprint(){
  if(rosterFingerprint)return rosterFingerprint;
  const snapshot=catalog({version:1,availability:{}});
  const records=snapshot.apps.map(({id,name,iconSha256,iconMimeType})=>
    ({id,name,iconSha256,iconMimeType}));
  // Include format metadata, so changes invalidate old versioned Android caches.
  rosterFingerprint=createHash("sha256").update(JSON.stringify({
    releaseVersion:activeCatalogVersion({}),records,
    formatsSchemaVersion:snapshot.formatsSchemaVersion,
    formatDetection:snapshot.formatDetection,
    formats:snapshot.formats,
    textFormats:snapshot.textFormats,
    onlineReferenceFormats:snapshot.onlineReferenceFormats,
  })).digest("hex");
  return rosterFingerprint;
}
const valid=s=>s && typeof s==="object" && !Array.isArray(s) &&
  (s.displayVersion===undefined || (Number.isSafeInteger(s.displayVersion) && s.displayVersion>0 && s.displayVersion<1_000_000_000)) &&
  Number.isSafeInteger(s.version) && s.version>=0 && s.version<1_000_000_000 &&
  Array.isArray(s.disabled) && s.disabled.length<=IDS.length &&
  s.disabled.every(x=>typeof x==="string" && IDS.includes(x)) &&
  new Set(s.disabled).size===s.disabled.length &&
  (s.enabled===undefined ||
    (Array.isArray(s.enabled) && s.enabled.length<=IDS.length &&
     s.enabled.every(id=>typeof id==="string" && IDS.includes(id) && !s.disabled.includes(id)) &&
     new Set(s.enabled).size===s.enabled.length)) &&
  (s.catalogFingerprint===undefined ||
    (typeof s.catalogFingerprint==="string" && /^[a-f0-9]{64}$/.test(s.catalogFingerprint))) &&
  (s.maintenance===undefined ||
    (Array.isArray(s.maintenance) && s.maintenance.length<=METHOD_IDS.size &&
     s.maintenance.every(id=>typeof id==="string" && METHOD_IDS.has(id)) &&
     new Set(s.maintenance).size===s.maintenance.length)) &&
  (s.methodRevisions===undefined ||
    (s.methodRevisions!==null && typeof s.methodRevisions==="object" &&
     !Array.isArray(s.methodRevisions) &&
     Object.keys(s.methodRevisions).length<=METHOD_IDS.size &&
     Object.entries(s.methodRevisions).every(([id,revision])=>
       METHOD_IDS.has(id) && Number.isSafeInteger(revision) &&
       revision>=0 && revision<=MAX_METHOD_REVISION)));

export async function loadProviderState(root=ROOT){
  const STATE=join(root,"switches.json");
  let raw;
  // Stat-validated cache: switches are read on every catalog/decode
  // request; identical bytes are served from memory, an operator toggle
  // (atomic rename) is visible on the next request.
  try{raw=await cachedReadFile(STATE);}
  catch(e){if(e?.code==="ENOENT")return empty();throw e;}
  if(raw.length>8192)throw Error("PROVIDER_STATE_INVALID");
  let state;
  try{state=JSON.parse(raw);}catch{throw Error("PROVIDER_STATE_INVALID");}
  if(!valid(state))throw Error("PROVIDER_STATE_INVALID");
  return state;
}
/** Reconcile on-disk state with the deployed roster/icon fingerprint once.
 * A previous admin toggle may have raised the cached version far above the
 * static release number. Never regress that version or overwrite disabled IDs.
 * The control volume is mounted only in production: file-based unit tests
 * without a volume continue using the static release baseline.
 */
export async function synchronizeCatalogVersion(env=process.env,{root=ROOT}={}){
  try{await access(root);}
  catch(error){
    if(error?.code==="ENOENT")return loadProviderState(root);
    throw error;
  }
  const fingerprint=catalogFingerprint();
  const previous=await loadProviderState(root);
  if(previous.catalogFingerprint===fingerprint)return previous;
  return locked(async()=>{
    const state=await loadProviderState(root);
    if(state.catalogFingerprint===fingerprint)return state;
    const floor=Math.floor(Date.now()/1000)-1_577_836_800;
    const next=Math.max(state.version,activeCatalogVersion(env),floor)+1;
    if(next>=1_000_000_000)throw Error("CATALOG_VERSION_EXHAUSTED");
    const updated={...state,version:next,catalogFingerprint:fingerprint};
    const file=join(root,"switches.json");
    const tmp=join(root,".switches-"+randomUUID());
    const handle=await open(tmp,"wx",0o600);
    try{await handle.writeFile(JSON.stringify(updated)+"\n","utf8");await handle.sync();}
    finally{await handle.close();}
    try{await rename(tmp,file);invalidateFileCache(file);}
    catch(error){await unlink(tmp).catch(()=>{});throw error;}
    return updated;
  },root);
}
export function providerPrerequisite(id,env=process.env){
  if(!IDS.includes(id))throw Error("INVALID_PROVIDER");
  if(env.CLOUD_API_ENABLED!=="true")return false;
  if(id==="hc-cloud")return env.CLOUD_HTTP_CUSTOM_IMPORT_ENABLED!=="false";
  if(id==="hexcustom-cloud")return hexCustomConfigured(env);
  if(id==="vex-cloud")return env.CLOUD_SERVER_VPN_ENABLED==="true";
  if(id==="onessh-cloud")return env.CLOUD_ONESSH_IMPORT_ENABLED!=="false";
  if(id==="sshtunnel-cloud")return env.CLOUD_SSHTUNNEL_IMPORT_ENABLED!=="false";
  if(id==="ehi-cloud")return ehiConfigured(env);
  if(id==="nur-tunnel")return nurConfigured(env);
  return providerEnabled(id,env);
}
export function providerEffective(id,state,env=process.env){
  if(!valid(state))throw Error("PROVIDER_STATE_INVALID");
  return providerPrerequisite(id,env) && providerAdministrativeEnabled(id,state) &&
    !methodMaintenance(state,id);
}
export function providerAdministrativeEnabled(id,state){
  if(!IDS.includes(id))throw Error("INVALID_PROVIDER");
  if(state.disabled.includes(id))return false;
  if(state.enabled?.includes(id))return true;
  return BROKER_IDS.has(id) && catalogDefaultEnabled(id);
}
function providerStatus(id,state,env){
  return {id,name:LABELS[id],configured:providerPrerequisite(id,env),
    enabled:providerEffective(id,state,env),
    administrativelyEnabled:providerAdministrativeEnabled(id,state),
    ...(PENDING_CATALOGS[id]?{pendingReason:PENDING_CATALOGS[id]}:{})};
}
export async function providerAllowed(id,env=process.env,{root=ROOT}={}){
  return providerEffective(id,await loadProviderState(root),env);
}
/**
 * Short editorial label the app may show as "CAT n". The sync
 * revision (state.version, an epoch-offset number in the hundreds
 * of millions, e.g. 216083341) is comparison-only and must never
 * reach the display: when no edition was ever set in switches.json
 * the old code returned null and app 1.1.52/1.1.53 fell back to
 * showing that revision as both CURRENT CAT and NEW CAT. Default
 * to the deployed release edition instead, and sanitize a stored
 * edition that is not a short label (never brick state loading:
 * valid() still accepts it, only the output is corrected).
 */
export const MAX_DISPLAY_VERSION=999999;
export function displayLabel(state){
 const edition=state?.displayVersion;
 return Number.isSafeInteger(edition)&&edition>=1&&
   edition<=MAX_DISPLAY_VERSION&&edition!==state.version
   ?String(edition):String(CATALOG_VERSION);
}
export async function providerOverview(env=process.env,{root=ROOT,syncCatalog=false}={}){
  // CAT 123: lock contention during version sync must not fail the catalog
  // download for every client; serve the last persisted state instead and
  // let the next request retry the sync. Other errors still propagate.
  let state;
  if(syncCatalog){
    try{state=await synchronizeCatalogVersion(env,{root});}
    catch(error){
      if(error?.message!=="PROVIDER_BUSY")throw error;
      state=await loadProviderState(root);
    }
  }else state=await loadProviderState(root);
  return {
    catalogVersion:Math.max(activeCatalogVersion(env),state.version),
    displayVersion:displayLabel(state),
    providers:IDS.map(id=>providerStatus(id,state,env)),
    disabledProviderIds:[...state.disabled],
    methodStatuses:methodStatuses(state),
  };
}
// Cross-request lock, needed because Next.js splits API routes into bundles.
// The critical section only reads/writes the small switches file, so a lock
// older than 30s can only be left by a crashed/restarted writer (for example
// a deploy restarting web mid-sync). Recover it instead of failing every
// catalog manifest forever with PROVIDER_BUSY; open("wx") still arbitrates
// between concurrent recoverers.
async function locked(callback,root=ROOT){
  const LOCK=join(root,"switches.lock");
  let file;
  for(let i=0;i<50;i++){
    try{file=await open(LOCK,"wx",0o600);break;}
    catch(e){
      if(e?.code!=="EEXIST")throw e;
      try{
        const info=await stat(LOCK);
        if(Date.now()-info.mtimeMs>30_000){await unlink(LOCK);continue;}
      }catch(error){if(error?.code==="ENOENT")continue;throw error;}
      await new Promise(resolve=>setTimeout(resolve,100));
    }
  }
  if(!file)throw Error("PROVIDER_BUSY");
  try{return await callback();}
  finally{await file.close();await unlink(LOCK).catch(()=>{});}
}

/** Editorial edition is explicit, audited and never substituted for sync revision. */
export async function updateDisplayVersion(edition,env=process.env,{root=ROOT,prepare=null}={}){
  if(!Number.isSafeInteger(edition)||edition<1||edition>MAX_DISPLAY_VERSION)throw Error("INVALID_DISPLAY_VERSION");
  if(env.CLOUD_FORCE_MAINTENANCE==="true")throw Error("MAINTENANCE_LOCKED");
  return locked(async()=>{
    const state=await loadProviderState(root);
    // A stored non-label edition (e.g. the sync revision written by
    // mistake) must not block setting the real short edition.
    const storedEdition=Number.isSafeInteger(state.displayVersion)&&
      state.displayVersion>=1&&state.displayVersion<=MAX_DISPLAY_VERSION
      ?state.displayVersion:0;
    if(edition<storedEdition)throw Error("DISPLAY_VERSION_ROLLBACK");
    if(edition===state.displayVersion)return providerOverview(env,{root});
    const version=Math.max(state.version,activeCatalogVersion(env),Math.floor(Date.now()/1000)-1_577_836_800)+1;
    if(version>=1_000_000_000)throw Error("CATALOG_VERSION_EXHAUSTED");
    const next={...state,version,displayVersion:edition,displayVersionAudit:[...(state.displayVersionAudit||[]).slice(-9),{from:state.displayVersion??null,to:edition,at:Date.now()}]};
    if(prepare)await prepare(next);
    const temp=join(root,".switches-"+randomUUID());const file=await open(temp,"wx",0o600);
    try{await file.writeFile(JSON.stringify(next)+"\n");await file.sync();}finally{await file.close();}
    try{await rename(temp,join(root,"switches.json"));invalidateFileCache(join(root,"switches.json"));}catch(e){await unlink(temp).catch(()=>{});throw e;}
    return providerOverview(env,{root});
  },root);
}
export async function updateProvider(id,enable,env=process.env,{root=ROOT}={}){
  if(!IDS.includes(id) || typeof enable!=="boolean")throw Error("INVALID_PROVIDER");
  if(env.CLOUD_FORCE_MAINTENANCE==="true")throw Error("MAINTENANCE_LOCKED");
  return locked(async()=>{
    const state=await loadProviderState(root);
    const disabled=new Set(state.disabled);
    const enabled=new Set(state.enabled||[]);
    if(enable){disabled.delete(id);if(!providerAdministrativeEnabled(id,state))enabled.add(id);}
    else{disabled.add(id);enabled.delete(id);}
    if(disabled.size===state.disabled.length && [...disabled].every(v=>state.disabled.includes(v)) &&
       enabled.size===(state.enabled||[]).length && [...enabled].every(v=>state.enabled?.includes(v)))
      return providerOverview(env,{root});
    // A version above the current epoch-offset seconds prevents stale Android
    // catalogs even across a fresh deployment or a previous QA version bump.
    const floor=Math.floor(Date.now()/1000)-1_577_836_800;
    const version=Math.max(state.version,activeCatalogVersion(env),floor)+1;
    if(version>=1_000_000_000)throw Error("CATALOG_VERSION_EXHAUSTED");
    const updated={...state,version,disabled:[...disabled].sort(),enabled:[...enabled].sort()};
    const STATE=join(root,"switches.json");
    const tmp=join(root,".switches-"+randomUUID());
    const file=await open(tmp,"wx",0o600);
    try{await file.writeFile(JSON.stringify(updated)+"\n","utf8");await file.sync();}
    finally{await file.close();}
    try{await rename(tmp,STATE);invalidateFileCache(STATE);}
    catch(e){await unlink(tmp).catch(()=>{});throw e;}
    return {
      catalogVersion:version,
      displayVersion:displayLabel(state),
      providers:IDS.map(k=>providerStatus(k,updated,env)),
      disabledProviderIds:[...updated.disabled],
      methodStatuses:methodStatuses(updated),
    };
  },root);
}

/** Operator-only method metadata; never infer a revision from a catalog version.
 * 'maintenance' is an explicit operational state and gates decoding.
 */
export async function updateMethodState(id,operation,maintenance,env=process.env,{root=ROOT}={}){
  if(!METHOD_IDS.has(id) ||
     !["revision","maintenance"].includes(operation) ||
     (operation==="maintenance" && typeof maintenance!=="boolean") ||
     (operation==="revision" && maintenance!==undefined))throw Error("INVALID_METHOD_STATE");
  if(env.CLOUD_FORCE_MAINTENANCE==="true")throw Error("MAINTENANCE_LOCKED");
  return locked(async()=>{
    const state=await loadProviderState(root);
    const was=methodMaintenance(state,id);
    if(operation==="maintenance" && was===maintenance)return providerOverview(env,{root});
    const methodRevisions={...(state.methodRevisions||{})};
    const maintained=new Set(state.maintenance||[]);
    if(operation==="revision"){
      const next=methodRevision(state,id)+1;
      if(next>MAX_METHOD_REVISION)throw Error("METHOD_REVISION_EXHAUSTED");
      methodRevisions[id]=next;
    }else if(maintenance)maintained.add(id);else maintained.delete(id);
    const floor=Math.floor(Date.now()/1000)-1_577_836_800;
    const version=Math.max(state.version,activeCatalogVersion(env),floor)+1;
    if(version>=1_000_000_000)throw Error("CATALOG_VERSION_EXHAUSTED");
    const next={...state,version,methodRevisions,maintenance:[...maintained].sort()};
    const tmp=join(root,".switches-"+randomUUID());
    const target=join(root,"switches.json");
    const handle=await open(tmp,"wx",0o600);
    try{await handle.writeFile(JSON.stringify(next)+"\n","utf8");await handle.sync();}
    finally{await handle.close();}
    try{await rename(tmp,target);invalidateFileCache(target);}
    catch(error){await unlink(tmp).catch(()=>{});throw error;}
    return {
      catalogVersion:version,
      displayVersion:displayLabel(state),
      providers:IDS.map(k=>providerStatus(k,next,env)),
      disabledProviderIds:[...next.disabled],
      methodStatuses:methodStatuses(next),
    };
  },root);
}
