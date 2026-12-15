import {randomBytes,createCipheriv,createDecipheriv,createHash} from 'node:crypto';
import {fail} from './config.mjs';

// One still image per support message (screenshot). The wire format is
// {attachment:{mimeType,dataBase64}} (legacy alias: data) where the value
// is canonical base64 (no data URI,
// no filename: a client-supplied name is never stored or echoed back).
// Only JPEG/PNG/WebP stills are accepted; GIF/SVG and animated PNG/WebP are
// rejected by content, never by the declared type alone. Metadata that can
// leak location/device details (EXIF/XMP/text chunks) is stripped before
// encryption, so what is stored and later served is the stripped image.
export const SUPPORT_ATTACHMENT_MAX_BYTES=2*1024*1024;
export const SUPPORT_ATTACHMENT_MAX_BASE64=Math.ceil(SUPPORT_ATTACHMENT_MAX_BYTES/3)*4;
const MAX_DIMENSION=8192;
const MAX_PIXELS=16*1024*1024;
const MIME_BY_KIND={jpeg:'image/jpeg',png:'image/png',webp:'image/webp'};
const EXT_BY_MIME={'image/jpeg':'jpg','image/png':'png','image/webp':'webp'};
const invalid=()=>fail('INVALID_ATTACHMENT',400);
function checkDimensions(width,height){
  if(!Number.isInteger(width)||!Number.isInteger(height)||
     width<1||height<1||width>MAX_DIMENSION||height>MAX_DIMENSION||
     width*height>MAX_PIXELS)invalid();
  return {width,height};
}
// CRC-32 (PNG chunk integrity) without an external dependency.
const CRC_TABLE=(()=>{const table=new Int32Array(256);
  for(let n=0;n<256;n++){let c=n;
    for(let k=0;k<8;k++)c=c&1?0xedb88320^(c>>>1):c>>>1;
    table[n]=c;}
  return table;})();
function crc32(buf,start,end){
  let c=0xffffffff;
  for(let i=start;i<end;i++)c=CRC_TABLE[(c^buf[i])&0xff]^(c>>>8);
  return (c^0xffffffff)>>>0;
}
function parsePng(buf){
  const signature=[0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a];
  if(buf.length<8+12+13+12||signature.some((b,i)=>buf[i]!==b))invalid();
  const kept=[buf.subarray(0,8)];
  let offset=8,width=0,height=0,seenIdat=false,seenIend=false,first=true;
  const strip=new Set(['eXIf','tEXt','iTXt','zTXt','tIME']);
  while(offset<buf.length){
    if(offset+12>buf.length)invalid();
    const length=buf.readUInt32BE(offset);
    const type=buf.toString('ascii',offset+4,offset+8);
    if(!/^[A-Za-z]{4}$/.test(type)||length>buf.length-offset-12)invalid();
    const dataStart=offset+8,dataEnd=dataStart+length;
    if(buf.readUInt32BE(dataEnd)!==crc32(buf,offset+4,dataEnd))invalid();
    if(first&&type!=='IHDR')invalid();
    if(type==='acTL')invalid(); // APNG: animated, not a still screenshot.
    if(type==='IHDR'){
      if(!first||length!==13)invalid();
      ({width,height}=checkDimensions(buf.readUInt32BE(dataStart),
        buf.readUInt32BE(dataStart+4)));
      const bitDepth=buf[dataStart+8],colorType=buf[dataStart+9];
      if(![1,2,4,8,16].includes(bitDepth)||![0,2,3,4,6].includes(colorType)||
         buf[dataStart+10]!==0||buf[dataStart+11]!==0||buf[dataStart+12]>1)invalid();
    }
    if(type==='IDAT')seenIdat=true;
    if(type==='IEND'){
      if(length!==0||dataEnd+4!==buf.length)invalid(); // no trailing polyglot bytes
      seenIend=true;
    }
    if(!strip.has(type))kept.push(buf.subarray(offset,dataEnd+4));
    first=false;
    offset=dataEnd+4;
  }
  if(!seenIdat||!seenIend)invalid();
  return {kind:'png',width,height,bytes:Buffer.concat(kept)};
}
function parseJpeg(buf){
  if(buf.length<4||buf[0]!==0xff||buf[1]!==0xd8||
     buf[buf.length-2]!==0xff||buf[buf.length-1]!==0xd9)invalid();
  const kept=[buf.subarray(0,2)];
  let offset=2,width=0,height=0,seenSof=false,seenSos=false;
  while(offset<buf.length-2){
    if(buf[offset]!==0xff)invalid();
    let markerAt=offset+1;
    while(markerAt<buf.length&&buf[markerAt]===0xff)markerAt++; // fill bytes
    if(markerAt>=buf.length)invalid();
    const marker=buf[markerAt];
    if(marker===0xd9)break; // EOI; exact end already verified above.
    if(marker===0x01||(marker>=0xd0&&marker<=0xd8))invalid(); // standalone before SOS
    if(markerAt+3>buf.length)invalid();
    const length=buf.readUInt16BE(markerAt+1);
    if(length<2||markerAt+1+length>buf.length)invalid();
    const segStart=markerAt+3,segEnd=markerAt+1+length;
    if(marker===0xc0||marker===0xc1||marker===0xc2){ // baseline/extended/progressive
      if(length<8)invalid();
      const components=buf[segStart+5];
      if(buf[segStart]!==8&&buf[segStart]!==12)invalid();
      if(components!==1&&components!==3)invalid(); // no CMYK/Adobe 4-component
      if(length!==8+3*components)invalid();
      ({width,height}=checkDimensions(buf.readUInt16BE(segStart+3),
        buf.readUInt16BE(segStart+1)));
      seenSof=true;
    }else if(marker>=0xc3&&marker<=0xcf&&marker!==0xc4&&marker!==0xc8&&marker!==0xcc){
      invalid(); // lossless/arithmetic SOF variants are not screenshots
    }
    // APP1 carries EXIF (GPS/device) and XMP; COM is free text. Drop both.
    if(marker!==0xe1&&marker!==0xfe)kept.push(buf.subarray(offset,segEnd));
    offset=segEnd;
    if(marker===0xda){ // SOS: entropy-coded data runs to the final EOI.
      seenSos=true;
      kept.push(buf.subarray(offset));
      offset=buf.length;
      break;
    }
  }
  if(!seenSof||!seenSos)invalid();
  return {kind:'jpeg',width,height,bytes:Buffer.concat(kept)};
}
function webpDimensions(buf,type,start,length){
  if(type==='VP8 '){
    if(length<10||(buf[start]&1)!==0||buf[start+3]!==0x9d||
       buf[start+4]!==0x01||buf[start+5]!==0x2a)invalid();
    return checkDimensions(buf.readUInt16LE(start+6)&0x3fff,
      buf.readUInt16LE(start+8)&0x3fff);
  }
  if(type==='VP8L'){
    if(length<5||buf[start]!==0x2f)invalid();
    const bits=buf.readUInt32LE(start+1);
    return checkDimensions((bits&0x3fff)+1,((bits>>>14)&0x3fff)+1);
  }
  invalid();
}
function parseWebp(buf){
  if(buf.length<20||buf.toString('ascii',0,4)!=='RIFF'||
     buf.toString('ascii',8,12)!=='WEBP'||
     buf.readUInt32LE(4)!==buf.length-8)invalid();
  const kept=[];
  let offset=12,width=0,height=0,seenImage=false,canvas=null;
  const strip=new Set(['EXIF','XMP ']);
  while(offset<buf.length){
    if(offset+8>buf.length)invalid();
    const type=buf.toString('ascii',offset,offset+4);
    const length=buf.readUInt32LE(offset+4);
    const dataStart=offset+8,dataEnd=dataStart+length;
    const paddedEnd=dataEnd+(length%2);
    if(dataEnd>buf.length||paddedEnd>buf.length)invalid();
    if(type==='ANIM'||type==='ANMF')invalid(); // animated WebP
    if(type==='VP8X'){
      if(offset!==12||length!==10)invalid();
      if(buf[dataStart]&0x02)invalid(); // animation flag
      canvas=checkDimensions(buf.readUIntLE(dataStart+4,3)+1,
        buf.readUIntLE(dataStart+7,3)+1);
    }else if(type==='VP8 '||type==='VP8L'){
      if(seenImage)invalid();
      ({width,height}=webpDimensions(buf,type,dataStart,length));
      seenImage=true;
    }
    if(!strip.has(type))kept.push(buf.subarray(offset,paddedEnd));
    offset=paddedEnd;
  }
  if(!seenImage)invalid();
  if(canvas&&(canvas.width!==width||canvas.height!==height))invalid();
  const body=Buffer.concat([Buffer.from('WEBP','ascii'),...kept]);
  const header=Buffer.alloc(8);
  header.write('RIFF','ascii');header.writeUInt32LE(body.length,4);
  return {kind:'webp',width,height,bytes:Buffer.concat([header,body])};
}
export function parseSupportImage(buf){
  if(!Buffer.isBuffer(buf)||buf.length<16||
     buf.length>SUPPORT_ATTACHMENT_MAX_BYTES)invalid();
  let parsed;
  if(buf[0]===0x89&&buf[1]===0x50)parsed=parsePng(buf);
  else if(buf[0]===0xff&&buf[1]===0xd8)parsed=parseJpeg(buf);
  else if(buf.toString('ascii',0,4)==='RIFF')parsed=parseWebp(buf);
  else invalid(); // GIF, SVG, everything else
  return {bytes:parsed.bytes,mimeType:MIME_BY_KIND[parsed.kind],
    width:parsed.width,height:parsed.height,byteSize:parsed.bytes.length,
    sha256:createHash('sha256').update(parsed.bytes).digest('hex')};
}
// Validates the {mimeType,dataBase64|data} wire object and returns the
// stripped image. Exactly one of the two base64 fields may be present.
// The declared type must match the sniffed content exactly.
export function parseSupportAttachment(input){
  if(!input||typeof input!=='object'||Array.isArray(input)||
     Object.keys(input).some(k=>!['mimeType','data','dataBase64'].includes(k))||
     (input.data!==undefined&&input.dataBase64!==undefined)||
     !Object.values(MIME_BY_KIND).includes(input.mimeType))invalid();
  const data=input.dataBase64??input.data;
  if(typeof data!=='string'||!data||
     data.length>SUPPORT_ATTACHMENT_MAX_BASE64||
     data.length%4!==0||
     !/^[A-Za-z0-9+/]+={0,2}$/.test(data))invalid();
  const buf=Buffer.from(data,'base64');
  if(buf.length>SUPPORT_ATTACHMENT_MAX_BYTES||
     buf.toString('base64')!==data)invalid(); // canonical base64 only
  const parsed=parseSupportImage(buf);
  if(parsed.mimeType!==input.mimeType)invalid();
  return parsed;
}
function attachmentAad({threadId,messageId,attachmentId,mimeType,width,height}){
  return Buffer.from('support-attachment-v1|'+threadId+'|'+messageId+'|'+
    attachmentId+'|'+mimeType+'|'+width+'x'+height);
}
export function encryptSupportAttachment(key,ids,image){
  const nonce=randomBytes(12);
  const cipher=createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(attachmentAad({...ids,mimeType:image.mimeType,
    width:image.width,height:image.height}));
  const ciphertext=Buffer.concat([cipher.update(image.bytes),cipher.final()]);
  return {nonce,authTag:cipher.getAuthTag(),ciphertext};
}
export function decryptSupportAttachment(key,row){
  try{
    const decipher=createDecipheriv('aes-256-gcm',key,row.nonce);
    decipher.setAAD(attachmentAad({threadId:row.thread_id,messageId:row.message_id,
      attachmentId:row.id,mimeType:row.mime_type,width:row.width,height:row.height}));
    decipher.setAuthTag(row.auth_tag);
    const bytes=Buffer.concat([decipher.update(row.ciphertext),decipher.final()]);
    if(bytes.length!==row.byte_size||
       createHash('sha256').update(bytes).digest('hex')!==row.sha256)
      fail('SUPPORT_ATTACHMENT_UNAVAILABLE',503);
    return bytes;
  }catch(e){
    if(e?.code==='SUPPORT_ATTACHMENT_UNAVAILABLE')throw e;
    fail('SUPPORT_ATTACHMENT_UNAVAILABLE',503);
  }
}
// Binary download response. Inline so the admin thumbnail and a click-to-open
// view work, but sandboxed/nosniff/no-store so a crafted image can never be
// sniffed or executed as a document on this origin, nor cached by proxies.
export function supportAttachmentResponse(attachment){
  const ext=EXT_BY_MIME[attachment.mimeType]||'bin';
  return new Response(attachment.bytes,{status:200,headers:{
    'Content-Type':attachment.mimeType,
    'Content-Length':String(attachment.bytes.length),
    'Content-Disposition':'inline; filename="support-'+attachment.id+'.'+ext+'"',
    'Cache-Control':'private, no-store, max-age=0',
    'X-Content-Type-Options':'nosniff',
    'Content-Security-Policy':"default-src 'none'; sandbox",
    'Cross-Origin-Resource-Policy':'same-origin',
    'Referrer-Policy':'no-referrer'
  }});
}
