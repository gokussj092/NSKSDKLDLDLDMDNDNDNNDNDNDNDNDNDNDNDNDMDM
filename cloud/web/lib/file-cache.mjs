/** Stat-validated, single-flight cache for small operator policy files
 * (switches.json, V2 policies, compatible-export policy).
 *
 * Every read still stats the file, so an operator change (atomic rename
 * changes ino/mtime/size) is visible on the very next request — the cache
 * only skips re-reading and re-parsing identical bytes, and collapses a
 * burst of concurrent readers into one read. Errors are never cached:
 * a missing/invalid file keeps failing exactly as before.
 */
import {readFile,stat} from "node:fs/promises";

const entries=new Map(); // path -> {ino,mtimeMs,size,text}
const inflight=new Map(); // path -> Promise<string>
let hits=0,misses=0;
const MAX_ENTRIES=64;

export async function cachedReadFile(path){
  const info=await stat(path); // ENOENT etc. propagate, uncached
  const hit=entries.get(path);
  if(hit&&hit.ino===info.ino&&hit.mtimeMs===info.mtimeMs&&hit.size===info.size){
    hits++;return hit.text;
  }
  let pending=inflight.get(path);
  if(!pending){
    misses++;
    pending=(async()=>{
      const text=await readFile(path,"utf8");
      // Re-stat after the read: only cache when the file did not change
      // underneath us, so a racing atomic rename cannot pin stale bytes
      // to the new file identity.
      try{
        const after=await stat(path);
        if(after.ino===info.ino&&after.mtimeMs===info.mtimeMs&&after.size===info.size){
          if(entries.size>=MAX_ENTRIES)entries.clear();
          entries.set(path,{ino:after.ino,mtimeMs:after.mtimeMs,size:after.size,text});
        }
      }catch{/* file vanished mid-read: serve bytes, cache nothing */}
      return text;
    })().finally(()=>{if(inflight.get(path)===pending)inflight.delete(path);});
    inflight.set(path,pending);
  }
  return pending;
}

/** Drop one path after an in-process write (the stat check would catch it
 * anyway; this also covers same-size/same-mtime rewrites). */
export function invalidateFileCache(path){entries.delete(path);}
export function fileCacheStats(){return {hits,misses,entries:entries.size};}
export function clearFileCache(){entries.clear();inflight.clear();hits=0;misses=0;}
