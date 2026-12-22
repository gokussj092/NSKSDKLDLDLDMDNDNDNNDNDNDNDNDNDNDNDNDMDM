import {requireAccount} from './auth.mjs';
import {safe,reply,requireOrigin,jsonBody,fail} from './config.mjs';
import {createSupportThread,sendSupportMessage,listUserSupport,listAdminSupport,
  supportSummary,listUserSupportSince,syncUserSupport,supportUnread,
  userSupportState,encodeSupportCursor,
  replyAdminSupport,assignSupportThread,escalateSupportThread,markSupportThreadRead,
  liftSupportSuspension,getSupportAttachment} from './support.mjs';
import {supportAttachmentResponse,
  SUPPORT_ATTACHMENT_MAX_BASE64} from './support-attachment.mjs';
import {adminSettings,validMutation} from '../c6-admin-auth.mjs';
import {requirePanel,can} from './staff.mjs';
import {touchStaffPresence} from './staff-presence.mjs';
// Text-only requests keep the historical 6200-byte cap. A request carrying
// one image may use the base64 of 2 MiB plus bounded JSON overhead; every
// other field is still size-validated by support.mjs.
const TEXT_BODY_MAX=6200;
const ATTACHMENT_BODY_MAX=SUPPORT_ATTACHMENT_MAX_BASE64+16384;
async function supportBody(request){
 const input=await jsonBody(request,ATTACHMENT_BODY_MAX);
 if(!input||typeof input!=='object'||Array.isArray(input))fail('INVALID_REQUEST');
 const raw=input.attachment?.dataBase64??input.attachment?.data;
 const data=typeof raw==='string'?raw.length:0;
 if(Buffer.byteLength(JSON.stringify(input),'utf8')-data>
    (data?16384:TEXT_BODY_MAX))fail('INPUT_TOO_LARGE',413);
 return input;
}
function attachmentId(request){
 const params=new URL(request.url).searchParams;
 if(!params.has('attachment'))return null;
 if([...params.keys()].some(k=>k!=='attachment'))fail('INVALID_REQUEST');
 return params.get('attachment');
}

export const supportUserRequest=request=>safe(async()=>{
 const session=await requireAccount(request);
 if(request.method==='GET'){
  const id=attachmentId(request);
  if(id!==null)return supportAttachmentResponse(await getSupportAttachment(id,
   {kind:'user',id:session.user.id}));
  const params=new URL(request.url).searchParams;
  const sharedAvatars=request.headers.get('x-spdecode-support-avatars')==='shared-v1';
  // Differential polling (opt-in; no params keeps the historical full
  // inbox): ?summary=1 is the lightweight unread counter, and
  // ?threadId=<uuid>&after=<lastMessageId> returns only newer messages.
  if([...params.keys()].length===1&&params.get('summary')==='1')
   return reply(await supportSummary(session.user.id));
  if([...params.keys()].sort().join(',')==='after,threadId')
   return reply(await listUserSupportSince(session.user.id,
    params.get('threadId'),params.get('after'),{sharedAvatars}));
  if([...params.keys()].length)fail('INVALID_REQUEST');
  return reply(await listUserSupport(session.user.id,{sharedAvatars}));
 }
 if(request.method!=='POST')fail('METHOD_NOT_ALLOWED',405);
 requireOrigin(request);
 const input=await supportBody(request);
 // Real-time differential sync + lightweight unread (Android op 11 POST).
 // The GET ?summary=1 / ?threadId&after= differential routes above and
 // the parameterless full inbox keep working unchanged for old clients.
 if(input.action==='sync'&&Object.keys(input).every(x=>['action','cursor','waitMs'].includes(x))&&
    (input.cursor===undefined||typeof input.cursor==='string')&&
    (input.waitMs===undefined||Number.isSafeInteger(input.waitMs)))
   return reply(await syncUserSupport(session.user.id,
     {cursor:input.cursor??null,waitMs:input.waitMs??0},
     {sharedAvatars:request.headers.get('x-spdecode-support-avatars')==='shared-v1'}));
 if(input.action==='unread'&&Object.keys(input).every(x=>x==='action'))
   return reply(await supportUnread(session.user.id));
 if(input.action==='read'&&Object.keys(input).every(x=>['action','threadId'].includes(x))){
   const result=await markSupportThreadRead(input.threadId,
     {kind:'user',id:session.user.id});
   // Expanded reply (best-effort): authoritative summary + cursor so
   // the client merges instead of re-downloading the inbox.
   try{
     const state=await userSupportState(session.user.id);
     const thread=state.threads.find(t=>t.id===input.threadId);
     if(thread){const {lastMessageId,...summary}=thread;
       return reply({...result,thread:summary,
         cursor:encodeSupportCursor(state),unreadTotal:state.unreadTotal,
         suspension:state.suspension});}
   }catch{}
   return reply(result);
 }
 if(input.action==='new'&&Object.keys(input).every(x=>['action','subject','category','message','attachment'].includes(x)))
   return reply(await createSupportThread(session.user.id,{subject:input.subject,category:input.category,message:input.message,attachment:input.attachment}),201);
 if(input.action==='send'&&Object.keys(input).every(x=>['action','threadId','message','attachment'].includes(x)))
   return reply(await sendSupportMessage(session.user.id,input.threadId,{message:input.message,attachment:input.attachment}));
 fail('INVALID_REQUEST');
});
export const supportAdminRequest=request=>safe(async()=>{
 // Permiso por acción (antes todo POST exigía support.write): leer y marcar leído
 // bastan con support.read; responder sigue exigiendo support.write.
 const principal=await requirePanel(request);
 // Presencia real: cualquier actividad del personal en soporte (listar, leer,
 // responder, asignar, escalar) refresca su clave 20 min. El owner no es
 // personal (no tiene sessionId) y no marca presencia. Best-effort: un fallo
 // de Redis jamás bloquea la petición.
 if(principal.sessionId)await touchStaffPresence(null,principal.id);
 if(request.method==='GET'){
   if(!can(principal,'support.read'))fail('FORBIDDEN',403);
   const id=attachmentId(request);
   // Any support.read staff may view any thread's image, assigned or not.
   if(id!==null)return supportAttachmentResponse(await getSupportAttachment(id,
     {kind:'staff',id:principal.id,canRead:true}));
   return reply(await listAdminSupport({principal}));
 }
 if(request.method!=='POST')fail('METHOD_NOT_ALLOWED',405);
 if(!validMutation(request,adminSettings()))fail('CSRF_REJECTED',403);
 const body=await supportBody(request);
 if(body.action==='assign'){
   if(!principal.capabilities.includes('support.assign'))fail('FORBIDDEN',403);
   return reply(await assignSupportThread(principal,body));
 }
 if(body.action==='read'){
   if(!can(principal,'support.read'))fail('FORBIDDEN',403);
   return reply(await markSupportThreadRead(body.threadId,{
     kind:'staff',id:principal.id,
     canSeeAll:principal.capabilities.includes('support.assign')}));
 }
 if(body.action==='liftSuspension'){
   if(!can(principal,'support.write'))fail('FORBIDDEN',403);
   if(Object.keys(body).some(k=>!['action','accountId'].includes(k)))fail('INVALID_REQUEST');
   return reply(await liftSupportSuspension(principal,body.accountId));
 }
 if(body.action==='escalate'){
   // Permission lives inside escalateSupportThread: support.assign on any
   // thread, or the assigned agent with support.write on their own thread.
   if(Object.keys(body).some(k=>!['action','threadId'].includes(k)))fail('INVALID_REQUEST');
   return reply(await escalateSupportThread(principal,body));
 }
 if(!can(principal,'support.write'))fail('FORBIDDEN',403);
 return reply(await replyAdminSupport({
   id:principal.id,name:principal.name,role:principal.role,
   avatar:principal.avatar??null,
   canAssign:principal.capabilities.includes('support.assign')
 },body));
});
