import {isDeepStrictEqual} from "node:util";

// Dark Tunnel text (2026-12-19): the VLESS split-blob variant only
// opens partially (sealed EncryptedConfig tail), exactly as the bot
// delivers it. Accept only that narrow shape: dark scheme text,
// structured document with incomplete decryptionStatus, matching
// rawText JSON and the single encrypted-fields warning. Every other
// partial text result stays rejected at the gateway.
export function allowsDarkTextPartial(kind,payload,result){
  if(kind!=="text"||typeof payload?.text!=="string"||
     !["dark://","darktunnel://","dt://","dtunnel://"].some(prefix=>
       payload.text.trim().toLowerCase().startsWith(prefix))||
     result?.kind!=="text"||result?.isPartial!==true||
     result?.structuredJson?.app?.package!=="net.darktunnel.app"||
     result?.structuredJson?.decryptionStatus?.complete!==false||
     !Number.isSafeInteger(result?.structuredJson?.decryptionStatus?.unresolvedFields)||
     result.structuredJson.decryptionStatus.unresolvedFields<=0||
     !Array.isArray(result?.warnings)||result.warnings.length!==1||
     result.warnings[0]!=="ENCRYPTED_FIELDS_PENDING")return false;
  try{return isDeepStrictEqual(JSON.parse(result.rawText),result.structuredJson);}
  catch{return false;}
}
