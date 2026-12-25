/** Private plain-JSON cache of authorized shared fixed-provider results. Never cache user input. */
import {randomUUID} from "node:crypto";
import {mkdir,open,readFile,readdir,rename,stat,unlink} from "node:fs/promises";
import {join} from "node:path";
import {jsonReply} from "./responses.mjs";
import {allowsHonestPartial,contradictsComplete,normalizePartialResult} from "./partial-result.mjs";

export const TTL_MS=4*60*60*1000;
export const REFRESH_AHEAD_MS=15*60*1000;
export const DEMAND_SECONDS=24*60*60;
export const MAX_ENTRY=6*1024*1024;
export const MAX_MKK_ENTRY=32*1024*1024;
const entryLimit=id=>id==="mkk-hyper"?MAX_MKK_ENTRY:MAX_ENTRY;
export const MAX_DISK=256*1024*1024;
const LEASE_MS=420_000,RETRY_SECONDS=300;
// Dead-provider exponential backoff: 5m -> 15m -> 30m -> 60m -> 120m cap,
// +/-20% jitter so providers do not retry in lockstep. The streak lives in
// its own key (survives the backoff window) and resets on any accepted
// result, so a recovered provider returns to the normal refresh cadence.
export const RETRY_SCHEDULE_SECONDS=Object.freeze([300,900,1800,3600,7200]);
export function retryDelaySeconds(streak,random=Math.random){
 const base=RETRY_SCHEDULE_SECONDS[Math.min(Math.max(1,streak)-1,RETRY_SCHEDULE_SECONDS.length-1)];
 const jitter=0.8+0.4*Math.min(1,Math.max(0,random()));
 return Math.round(base*jitter);
}
const PREFIX="spc8:catalog-cache:v1:";
const GLOBAL=PREFIX+"refresh";
const WRITE=PREFIX+"write";
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const safeId=id=>typeof id==="string"&&/^[a-z0-9-]{1,48}$/.test(id);
// Dedicated SSH-account catalogs remain excluded from shared caching.
const EXCLUDED=new Set(["opentunnel-ssh","speigo-vpn-ssh"]);
export const cacheable=id=>safeId(id)&&!EXCLUDED.has(id);
export const cacheEnabled=(env=process.env)=>env.CLOUD_SERVER_VPN_CACHE_ENABLED==="true";
const rootDefault=()=>process.env.CLOUD_SERVER_VPN_CACHE_ROOT||"/app/server-vpn-results";
const expiryError=()=>Object.assign(Error("SERVICE_UNAVAILABLE"),{code:"SERVICE_UNAVAILABLE"});
const demandKey=id=>PREFIX+"demand:"+id;
const lockKey=id=>PREFIX+"lock:"+id;
const backoffKey=id=>PREFIX+"retry:"+id;
const streakKey=id=>PREFIX+"retry-streak:"+id;
async function armBackoff(redis,id,random){
 const streak=await redis.incr(streakKey(id));
 await redis.expire(streakKey(id),7*86400);
 await redis.set(backoffKey(id),String(streak),{EX:retryDelaySeconds(streak,random)});
 return streak;
}
async function resetBackoff(redis,id){
 await redis.del(streakKey(id));await redis.del(backoffKey(id));
}
const pathFor=(root,id)=>join(root,"catalog-"+id+".json");
const SCHEMA=2;
const complete=(id,value)=>value?.status==="success"&&value.isPartial===false&&typeof value.rawText==="string"&&value.rawText.length>0&&!contradictsComplete(value,id,true);
// CAT 163: an accepted honest partial live catalog is cached like a
// complete one (same TTL, revalidated on every read through this
// same gate, no retry backoff). User file/text results never reach
// this cache; only fixed-provider live catalogs do. A result that
// claims complete while its document says partial is never cached.
function honestPartial(id,value){
 if(value?.kind==="nur_catalog")return allowsHonestPartial("catalog",{},value);
 return allowsHonestPartial("server-vpn",{providerId:id},value);
}
// MKK is a fixed-source aggregate. Its worker contract already validates the
// full document; a successful partial must retain its explicit source warning.
function accepted(id,value){
 if(id!=="mkk-hyper")return complete(id,value)||honestPartial(id,value);
 if(value?.status!=="success"||value.kind!=="vpn_catalog"||value.providerId!==id||
    typeof value.rawText!=="string"||!value.rawText.length)return false;
 const doc=value.structuredJson;
 if(doc?.provider!==id||doc.sourceCount!==4||!Array.isArray(doc.sources)||
    doc.sources.length!==4||
    doc.sources.some((s,i)=>s?.name!==["servers","static","subscriptions","legacy-subscriptions"][i]||
       !["ok","error"].includes(s.status)))return false;
 const good=doc.sources.filter(s=>s.status==="ok").length;
 if(good<1||doc.successfulSources!==good||doc.complete!==(good===4))return false;
 return good===4?value.isPartial===false:
   value.isPartial===true&&Array.isArray(value.warnings)&&value.warnings.includes("PARTIAL_SOURCE_FAILURE");
}
async function acquire(redis,key,ms=LEASE_MS){
 const token=randomUUID();
 return await redis.set(key,token,{NX:true,PX:ms})==="OK"?token:null;
}
async function release(redis,key,token){
 if(!token)return;
 await redis.eval("if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) else return 0 end",
  {keys:[key],arguments:[token]}).catch(()=>{});
}
async function readEntry({root,id,revision,now}){
 try{
  const file=pathFor(root,id),info=await stat(file);
  if(!info.isFile()||(info.mode&0o077)!==0||info.size<2||info.size>entryLimit(id))return null;
  const bytes=await readFile(file);
  if(bytes.length<2||bytes.length>entryLimit(id))return null;
  const item=JSON.parse(bytes.toString("utf8"));
  // Entries cached before the unresolvedFields normalization may
  // carry sealedFields only; fix on read instead of serving a
  // document app 1.1.52/1.1.53 rejects until the TTL expires.
  if(item&&typeof item==="object")normalizePartialResult(item.result);
  if(item?.schema!==SCHEMA||item.id!==id||item.revision!==revision||
     !Number.isSafeInteger(item.createdAt)||item.createdAt>now()+5000||
     !accepted(id,item.result))return null;
  return item;
 }catch{return null;}
}
function current(item,now){return item&&now()-item.createdAt<TTL_MS;}
function reply(item){return jsonReply({...item.result,requestId:randomUUID()},200);}
async function writeEntry(redis,ctx,result,lockToken){
 // The original worker response is already validated by fetchWorker.
 normalizePartialResult(result);
 if(!accepted(ctx.id,result)||await redis.get(lockKey(ctx.id))!==lockToken)return false;
 const safe={...result};delete safe.requestId;
 const bytes=Buffer.from(JSON.stringify({schema:SCHEMA,id:ctx.id,revision:ctx.revision,createdAt:ctx.now(),result:safe}));
 if(bytes.length>entryLimit(ctx.id))return false;
 const writer=await acquire(redis,WRITE,60_000);
 if(!writer)return false;
 let tmp;
 try{
  await mkdir(ctx.root,{recursive:true,mode:0o700});
  let total=0;
  const file=pathFor(ctx.root,ctx.id);
  for(const name of await readdir(ctx.root)){
   const legacy=/^catalog-[a-z0-9-]{1,48}\.bin$/.test(name);
   if(!legacy&&!/^catalog-[a-z0-9-]{1,48}\.json$/.test(name)&&!/^\.tmp-[a-f0-9-]{36}$/.test(name))continue;
   const other=join(ctx.root,name);
   try{
    const info=await stat(other);
    if(other===file)continue;
    // Old encrypted entries are disposable; do not decrypt/migrate them.
    if(legacy||ctx.now()-info.mtimeMs>TTL_MS){
     try{await unlink(other);}catch{total+=info.size;}
    }else total+=info.size;
   }catch{}
  }
  if(total+bytes.length>MAX_DISK)return false;
  if(await redis.get(lockKey(ctx.id))!==lockToken||!await ctx.isCurrent())return false;
  tmp=join(ctx.root,".tmp-"+randomUUID());
  const out=await open(tmp,"wx",0o600);try{await out.writeFile(bytes);await out.sync();}finally{await out.close();}
  // Recheck provider revision/maintenance before atomic publication.
  if(await redis.get(lockKey(ctx.id))!==lockToken||!await ctx.isCurrent())return false;
  await rename(tmp,file);return true;
 }finally{if(tmp)await unlink(tmp).catch(()=>{});await release(redis,WRITE,writer);}
}
async function requestContext(redis,config){
 const {id,revision,load}=config;
 const ctx={id,revision,load,root:config.root??rootDefault(),
  now:config.now??Date.now,isCurrent:config.isCurrent??(async()=>true)};
 if(!cacheable(id)||typeof revision!=="string"||!revision)return null;
 return ctx;
}
/** On a miss only the Redis lease owner calls the worker. Hits never occupy worker slots. */
export async function sharedCatalog(redis,config){
 if(!(config.enabled??cacheEnabled())||!cacheable(config.id))return config.load();
 const ctx=await requestContext(redis,config);if(!ctx)return config.load();
 await redis.set(demandKey(ctx.id),"1",{EX:DEMAND_SECONDS});
 if(!await ctx.isCurrent())throw expiryError();
 const cached=await readEntry(ctx);
 if(current(cached,ctx.now))return reply(cached);
 if(await redis.get(backoffKey(ctx.id)))throw expiryError();
 const token=await acquire(redis,lockKey(ctx.id));
 if(!token){
  const begin=ctx.now(),wait=config.sleep??delay;
  // Bound total wait; never launch a duplicate if another request owns a miss.
  while(ctx.now()-begin<(config.waitMs??160_000)){
   await wait(1000);
   if(!await redis.get(lockKey(ctx.id)))break;
  }
  // Last look closes the race between publication and lock release.
  const item=await readEntry(ctx);if(current(item,ctx.now)&&await ctx.isCurrent())return reply(item);
  throw expiryError();
 }
 try{
  const item=await readEntry(ctx);
  if(!await ctx.isCurrent())throw expiryError();
  if(current(item,ctx.now))return reply(item);
  const response=await ctx.load();
  if(!await ctx.isCurrent())throw expiryError();
  if(response.ok){
   const result=await response.clone().json().catch(()=>null);
   if(accepted(ctx.id,result)){
    await resetBackoff(redis,ctx.id).catch(()=>{});
    await writeEntry(redis,ctx,result,token).catch(()=>false);
   }else await armBackoff(redis,ctx.id,config.random).catch(()=>{});
  }else if(response.status!==429){
   await armBackoff(redis,ctx.id,config.random).catch(()=>{});
  }
  return response;
 }catch(error){if(!["RATE_LIMITED","ENGINE_UNAVAILABLE"].includes(error?.code))await armBackoff(redis,ctx.id,config.random).catch(()=>{});throw error;}
 finally{await release(redis,lockKey(ctx.id),token);}
}
/** One background refresh at a time across processes; no cold-start bulk warming. */
export async function renewDemandedCatalog(redis,configs){
 if(!configs.length)return false;
 const global=await acquire(redis,GLOBAL);if(!global)return false;
 try{
  // Leave interactive work priority; the loader also obtains the normal global slot.
  await redis.zRemRangeByScore("spsec:active:global","-inf",Date.now()-300_000);
  if(await redis.zCard("spsec:active:global")>0)return false;
  for(const config of configs){
   if(!(config.enabled??cacheEnabled())||!cacheable(config.id))continue;
   const ctx=await requestContext(redis,config);if(!ctx)continue;
   if(!await redis.get(demandKey(ctx.id))||await redis.get(backoffKey(ctx.id)))continue;
   if(!await ctx.isCurrent())continue;
   // Do not parse every large catalog on every scheduler tick.
   let age=Infinity;
   try{age=ctx.now()-(await stat(pathFor(ctx.root,ctx.id))).mtimeMs;}catch{}
   if(age<TTL_MS-REFRESH_AHEAD_MS)continue;
   const token=await acquire(redis,lockKey(ctx.id));if(!token)continue;
   try{
    const old=await readEntry(ctx);
    if(old&&ctx.now()-old.createdAt<TTL_MS-REFRESH_AHEAD_MS)continue;
    if(!await ctx.isCurrent())continue;
    const response=await ctx.load();
    if(response.status!==429){
     const result=response.ok?await response.json().catch(()=>null):null;
     // Never degrade an unexpired complete snapshot to a partial
     // one; a partial snapshot upgrades to complete on renewal.
     const downgrade=current(old,ctx.now)&&old.result.isPartial===false&&result?.isPartial===true;
     if(downgrade||!accepted(ctx.id,result))
      await armBackoff(redis,ctx.id,config.random).catch(()=>{});
     else{
      await resetBackoff(redis,ctx.id).catch(()=>{});
      // Provider is alive; a local publish failure only needs the short
      // retry, never an escalating dead-provider streak.
      if(!await writeEntry(redis,ctx,result,token))
       await redis.set(backoffKey(ctx.id),"0",{EX:RETRY_SECONDS});
     }
    }
    return true;
   }catch(error){if(!["RATE_LIMITED","ENGINE_UNAVAILABLE"].includes(error?.code))await armBackoff(redis,ctx.id,config.random).catch(()=>{});return true;}
   finally{await release(redis,lockKey(ctx.id),token);}
  }
  return false;
 }finally{await release(redis,GLOBAL,global);}
}
