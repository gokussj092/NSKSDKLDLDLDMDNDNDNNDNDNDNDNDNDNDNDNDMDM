import {isDeepStrictEqual} from "node:util";

/**
 * Shared honest-partial contract (CAT 163, Pedro order 2026-12-20:
 * partial results are delivered labelled "(Parcial)", never blocked
 * and never presented as complete).
 *
 * A partial worker result is accepted only in this strict shape:
 * status "success", isPartial true, warnings exactly
 * ["ENCRYPTED_FIELDS_PENDING"], a structuredJson object whose
 * decryptionStatus proves fields stayed sealed (complete:false plus
 * a positive unresolved/sealed/failed/missing count or location
 * list), rawText that parses as JSON deep-equal to structuredJson,
 * and provider/kind/format consistent with the request. Audited
 * document shapes without a decryptionStatus count are the
 * multisource bundle (top-level complete:false with catalogs/
 * sources content, e.g. Edoz), MK Tunnel (complete:false,
 * unresolvedFields:0 because local preset_configs are absent) and
 * DocNet (configs list, provider disabled in the catalog).
 * MKK (PARTIAL_SOURCE_FAILURE), HC (HC_UNRESOLVED_FIELDS) and Dark
 * Tunnel keep their own narrow validators.
 */
const record=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const count=x=>Number.isSafeInteger(x)&&x>=0;
const stringList=x=>Array.isArray(x)&&x.every(v=>typeof v==="string"&&v.length>0);
const positive=x=>(count(x)&&x>0)||(stringList(x)&&x.length>0);

/** True when a decryptionStatus record proves sealed fields remain. */
export function decryptionStatusPartial(status){
  if(!record(status)||status.complete!==false)return false;
  // Known counters/lists, when present, must be well-formed; a
  // corrupt status never proves anything.
  for(const key of ["unresolvedFields","failed","locations"])
    if(status[key]!==undefined&&!count(status[key])&&!stringList(status[key]))
      return false;
  for(const key of ["sealedFields","failedFields","failed_fields"])
    if(status[key]!==undefined&&!count(status[key])&&!stringList(status[key]))
      return false;
  for(const [key,value] of Object.entries(status)){
    if(key==="complete")continue;
    if(/unresolved|sealed|failed|missing|pending|locations/i.test(key)&&positive(value))
      return true;
  }
  // Zero sealed fields can still be honest when the status itself
  // explains what is missing (non-empty reason/missing descriptor).
  return status.unresolvedFields===0&&Object.entries(status).some(([key,value])=>
    !["complete","unresolvedFields"].includes(key)&&
    ((typeof value==="string"&&value.length>0)||(stringList(value)&&value.length>0)));
}

/** True when the structured document itself proves it is partial. */
export function honestPartialDocument(doc,providerId=null,catalog=false){
  if(!record(doc))return false;
  const keys=Object.keys(doc).filter(key=>key!=="decryptionStatus"&&key!=="complete");
  if(keys.length<1||keys.every(key=>doc[key]===null||doc[key]===undefined))return false;
  const status=doc.decryptionStatus;
  if(status!==undefined){
    if(!record(status)||typeof status.complete!=="boolean")return false;
    if(status.complete===true)return false;
    if(decryptionStatusPartial(status))return true;
    // MK Tunnel: 0 sealed fields, partial only because the local
    // preset_configs are not part of the live document.
    if(providerId==="mk-tunnel-vpn"&&status.unresolvedFields===0&&
       Array.isArray(doc.preset_configs)&&record(doc.servers))return true;
    // Fall through: a multisource bundle may still prove partial
    // through its top-level complete:false below.
    if(doc.complete!==false)return false;
  }
  if(catalog&&doc.complete===false)
    return (record(doc.catalogs)&&Object.keys(doc.catalogs).length>0)||
      (Array.isArray(doc.sources)&&doc.sources.length>0)||
      (Array.isArray(doc.configs)&&doc.configs.length>0)||
      record(doc.servers)||Array.isArray(doc.Servers);
  // DocNet: configuration fields stay sealed, document is the
  // configs list only (card disabled; shape kept for re-enabling).
  if(providerId==="docnet-vpn")
    return Array.isArray(doc.configs)&&doc.configs.length>0&&
      doc.configs.every(record)&&
      (doc.total===undefined||doc.total===doc.configs.length);
  return false;
}

/**
 * App 1.1.52/1.1.53 reject a partial document whose decryptionStatus
 * carries sealedFields (Singapore Plus/KSH/VIP shape) without the
 * unresolvedFields count other routes emit. Normalize on the server:
 * add unresolvedFields next to the sealed/failed evidence, never
 * removing or rewriting any existing field. A list counts its
 * entries; a count is copied as-is. Only complete:false statuses are
 * touched, and an already-valid unresolvedFields is left alone.
 * Bounded walk: decryptionStatus may sit at the top level or nested
 * in a multisource bundle.
 */
const sealedCount=status=>{
  for(const key of ["sealedFields","failedFields","failed_fields","sealed","failed"]){
    const value=status[key];
    if(count(value))return value;
    if(stringList(value))return value.length;
  }
  return null;
};
export function normalizePartialDocument(doc){
  let changed=false,seen=0;
  const walk=(node,depth)=>{
    if(seen++>200000||depth>12||node===null||typeof node!=="object")return;
    if(record(node)&&record(node.decryptionStatus)&&
       node.decryptionStatus.complete===false&&
       !count(node.decryptionStatus.unresolvedFields)){
      const sealed=sealedCount(node.decryptionStatus);
      if(sealed!==null){node.decryptionStatus.unresolvedFields=sealed;changed=true;}
    }
    for(const value of Object.values(node))walk(value,depth+1);
  };
  walk(doc,0);
  return changed;
}
/**
 * Normalize one worker/cache result in place. rawText is re-rendered
 * only when it parsed deep-equal to structuredJson before the change,
 * so the rawText==structuredJson parity every validator relies on is
 * preserved; a result whose rawText does not match is left untouched
 * for the existing validators to reject.
 */
export function normalizePartialResult(result){
  if(!record(result)||!record(result.structuredJson))return result;
  let parity=false;
  try{parity=typeof result.rawText==="string"&&
    isDeepStrictEqual(JSON.parse(result.rawText),result.structuredJson);}
  catch{parity=false;}
  if(!parity)return result;
  if(normalizePartialDocument(result.structuredJson))
    result.rawText=JSON.stringify(result.structuredJson);
  return result;
}

/**
 * Gateway/cache gate for one worker result. `kind` is the gateway
 * route ("file"|"text"|"server-vpn"|"catalog"), `payload` the
 * request payload (format/providerId), `result` the worker reply.
 */
export function allowsHonestPartial(kind,payload,result){
  if(result?.status!=="success"||result.isPartial!==true||
     !Array.isArray(result.warnings)||result.warnings.length!==1||
     result.warnings[0]!=="ENCRYPTED_FIELDS_PENDING"||
     typeof result.rawText!=="string"||!result.rawText.length||
     !record(result.structuredJson))return false;
  let providerId=null;
  if(kind==="server-vpn"){
    if(typeof payload?.providerId!=="string"||!payload.providerId||
       result.kind!=="vpn_catalog"||result.providerId!==payload.providerId)
      return false;
    providerId=payload.providerId;
  }else if(kind==="file"){
    if(typeof payload?.format!=="string"||!payload.format||
       result.format!==payload.format||
       (result.kind!==undefined&&result.kind!=="file"))return false;
  }else if(kind==="text"){
    if(result.kind!=="text"||result.providerId!==undefined)return false;
  }else if(kind==="catalog"){
    if(result.kind!=="nur_catalog"||result.providerId!==undefined)return false;
  }else return false;
  if(!honestPartialDocument(result.structuredJson,providerId,kind==="server-vpn"||kind==="catalog"))return false;
  try{return isDeepStrictEqual(JSON.parse(result.rawText),result.structuredJson);}
  catch{return false;}
}

/** True when a result claims complete but its document proves
 * partial (same evidence bar as acceptance, so a bare
 * complete:false with no sealed-field evidence never breaks a
 * route that serves complete today). */
export function contradictsComplete(result,providerId=null,catalog=false){
  return honestPartialDocument(result?.structuredJson,providerId,catalog);
}
