"use client";
import {useCallback,useEffect,useMemo,useRef,useState} from 'react';
import {useRouter} from 'next/navigation';
import Link from 'next/link';
import {useAdminI18n} from './admin-i18n.jsx';
import {redirectToAdminLogin,redirectToStaffPassword} from './admin-session.jsx';
// Labels come from admin-i18n (support.category.* / support.status.* /
// support.priority.*); these sets only guard unknown server values.
const CATEGORIES=new Set(['technical','apk','payments','account','other']);
const STATUSES=new Set(['open','answered','closed']);
const PRIORITIES=new Set(['low','normal','high']);
const SUSPENSION_REASONS={TOO_MANY_TICKETS:'demasiados tickets en un día',
  too_many_tickets:'demasiados tickets en un día'};
const DRAFT_KEY='spdecode-support-drafts-v1';
const MAX_IMAGE_BYTES=2*1024*1024;
const IMAGE_TYPES=new Set(['image/jpeg','image/png','image/webp']);
function AttachmentImage({attachment}){
 const {t}=useAdminI18n();
 if(!attachment||!/^[0-9a-f-]{36}$/.test(attachment.id||'')||
    !IMAGE_TYPES.has(attachment.mimeType))return null;
 const src='/api/admin/support?attachment='+encodeURIComponent(attachment.id);
 const kb=Math.max(1,Math.round((attachment.byteSize||0)/1024));
 return <span style={{display:'block',marginTop:6}}>
  <a href={src} target="_blank" rel="noopener noreferrer"
   aria-label={t('support.imageOpen')}>
   <img src={src} alt={t('support.imageAttached')} loading="lazy"
    style={{display:'block',maxWidth:'min(280px,100%)',maxHeight:340,width:'auto',
     height:'auto',objectFit:'contain',borderRadius:12,background:'#000',
     border:'1px solid #242424'}}/>
  </a>
  <small className="sp-support-image-state">
   {t('support.imageAttached')} · {attachment.mimeType} · {attachment.width}×{attachment.height} · {kb} KB · {t('support.imageTap')}</small>
 </span>;
}
async function shrinkImage(file){
 const bitmap=await createImageBitmap(file);
 try{
  for(const [maxDim,quality] of [[2048,.85],[1600,.75],[1280,.65]]){
   const scale=Math.min(1,maxDim/Math.max(bitmap.width,bitmap.height));
   const canvas=document.createElement('canvas');
   canvas.width=Math.max(1,Math.round(bitmap.width*scale));
   canvas.height=Math.max(1,Math.round(bitmap.height*scale));
   const ctx=canvas.getContext('2d');
   ctx.fillStyle='#000';ctx.fillRect(0,0,canvas.width,canvas.height);
   ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);
   const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',quality));
   if(blob&&blob.size<=MAX_IMAGE_BYTES)return blob;
  }
  return null;
 }finally{bitmap.close?.();}
}
function readDrafts(){
 try{return JSON.parse(localStorage.getItem(DRAFT_KEY)||'{}')||{};}catch{return {};}
}
function writeDraft(id,text){
 try{
  const drafts=readDrafts();
  if(text)drafts[id]=text;else delete drafts[id];
  localStorage.setItem(DRAFT_KEY,JSON.stringify(drafts));
 }catch{}
}
function avatar(src){
 if(typeof src!=='string')return null;
 if(/^https:\/\/lh[3-6]\.googleusercontent\.com\//.test(src))return src;
 if(/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(src)&&src.length<115000)return src;
 return null;
}
function Initial({name,src}){
 return avatar(src)?<img className="sp-conversation-avatar" src={avatar(src)} alt=""/>:
 <div className="sp-conversation-avatar sp-initial">{name?.slice(0,1)?.toUpperCase()||'?'}</div>;
}
function SenderLabel({message,customLabels={}}){
 const {t}=useAdminI18n();
 const staff=message.sender==='admin';
 const role=customLabels[message.agent?.role]||
  (message.agent?.role==='owner'?'Propietario':message.agent?.role==='admin'?'Administración':
   message.agent?.role==='moderator'?'Moderación':'Asistente');
 return <span>{staff?(message.agent?.name||'Yamada')+' · '+role:t('support.client')}</span>;
}
function isSuspended(t){
 if(!t?.suspension)return false;
 if(!t.suspension.suspendedUntil)return true;
 return new Date(t.suspension.suspendedUntil).getTime()>Date.now();
}
function suspensionLabel(s){
 if(!s?.suspendedUntil)return 'Suspendido';
 const ms=new Date(s.suspendedUntil).getTime()-Date.now();
 if(!(ms>0))return 'Suspendido';
 if(ms<3600000)return 'Suspendido · quedan '+Math.max(1,Math.ceil(ms/60000))+' min';
 return 'Suspendido · hasta '+new Date(s.suspendedUntil)
  .toLocaleTimeString('es-MX',{hour:'2-digit',minute:'2-digit'});
}
function suspensionDetail(s){
 const reason=SUSPENSION_REASONS[s?.reason]||s?.reason||'demasiados tickets en un día';
 return 'Motivo: '+reason+' · Suspensiones previas: '+(s?.priorCount??0);
}
function errorText(data,status,fallback,locale='es'){
 const en=locale==='en';
 const code=data?.error?.code;
 if(typeof navigator!=='undefined'&&!navigator.onLine)
  return en?'No internet connection. Check your network and retry.':'Sin conexión a internet. Revisa tu red y reintenta.';
 if(code==='SUPPORT_NOT_ASSIGNED')return 'Solo el agente asignado puede responder este ticket.';
 if(code==='SUPPORT_THREAD_CLOSED'||status===409)
  return 'La conversación está cerrada. Reábrela antes de responder.';
 if(code==='SUPPORT_RATE_LIMITED'||code==='SUPPORT_SUSPENDED'||status===429)
  return 'Demasiadas solicitudes. Espera un momento y vuelve a intentarlo.';
 if(code==='SUPPORT_NOT_FOUND'||status===404)
  return 'La conversación ya no existe. Recarga la bandeja.';
 if(code==='SUPPORT_ATTACHMENT_UNAVAILABLE')
  return en?'The image could not be stored. Try sending it again.':'La imagen no se pudo guardar. Inténtalo de nuevo.';
 if(code==='INVALID_ATTACHMENT')
  return en?'The image is not valid. Use a JPG, PNG or WebP screenshot up to 2 MB, not animated.':'La imagen no es válida. Usa una captura JPG, PNG o WebP de hasta 2 MB, sin animación.';
 if(code==='INPUT_TOO_LARGE')return en?'The image exceeds the 2 MB limit.':'La imagen supera el límite de 2 MB.';
 if(code==='INVALID_REQUEST'||code==='INVALID_SUBJECT')
  return 'Revisa los datos: el título debe tener entre 4 y 100 caracteres.';
 if(code==='FORBIDDEN'||status===403)return en?'You do not have permission for this action.':'No tienes permiso para realizar esta acción.';
 if(code==='UNAUTHORIZED'||status===401)return en?'Your session expired. Sign in again.':'Tu sesión expiró. Vuelve a iniciar sesión.';
 return fallback;
}
function fullDate(value,locale='es-MX'){
 const d=new Date(value);
 if(Number.isNaN(d.getTime()))return '—';
 return d.toLocaleString(locale,{day:'2-digit',month:'short',year:'numeric',
  hour:'2-digit',minute:'2-digit'});
}
export default function AdminSupport(){
 const {locale,t,dateLocale}=useAdminI18n();
 const categoryLabel=value=>CATEGORIES.has(value)?t('support.category.'+value):(value||t('support.category.other'));
 const statusLabel=value=>STATUSES.has(value)?t('support.status.'+value):value;
 const priorityLabel=value=>PRIORITIES.has(value)?t('support.priority.'+value):t('support.priority.normal');
 const router=useRouter(),endRef=useRef(null),scrollerRef=useRef(null),searchRef=useRef(null),fileRef=useRef(null),
  nearBottomRef=useRef(true),justOpenedRef=useRef(false);
 const [threads,setThreads]=useState([]),[unreadTotal,setUnreadTotal]=useState(0),
 [access,setAccess]=useState(null),[customRoles,setCustomRoles]=useState([]),
 [active,setActive]=useState(''),[answer,setAnswer]=useState(''),[busy,setBusy]=useState(false),
 [error,setError]=useState(''),[notice,setNotice]=useState(''),[filter,setFilter]=useState('all'),
 [query,setQuery]=useState(''),[loading,setLoading]=useState(true),[loadError,setLoadError]=useState(''),
 [refreshError,setRefreshError]=useState(false),
 [editingTitle,setEditingTitle]=useState(false),[titleDraft,setTitleDraft]=useState(''),
 [showSuspDetail,setShowSuspDetail]=useState(false),
 [confirmEscalate,setConfirmEscalate]=useState(false),[pendingImage,setPendingImage]=useState(null);
 const threadsRef=useRef(threads);
 useEffect(()=>{threadsRef.current=threads;},[threads]);
 const load=useCallback(async()=>{
  try{
   const [r,a]=await Promise.all([
    fetch('/api/admin/support',{credentials:'same-origin',cache:'no-store'}),
    fetch('/api/admin/access',{credentials:'same-origin',cache:'no-store'})]);
   if(r.status===401||a.status===401){redirectToAdminLogin();return;}
   if(!r.ok||!a.ok)throw Error('No se pudieron cargar las conversaciones.');
   const auth=(await a.json()).principal;
   if(auth.mustChangePassword){redirectToStaffPassword();return;}
   const payload=await r.json();
   setAccess(auth);setThreads(payload.threads||[]);setUnreadTotal(payload.unreadTotal||0);
   setLoadError('');setRefreshError(false);
   if(auth.capabilities?.includes('staff.read')){
    const staffResponse=await fetch('/api/admin/staff',{cache:'no-store'});
    if(staffResponse.ok){
     const staffPayload=await staffResponse.json();
     setCustomRoles(staffPayload.roleDefinitions||[]);
    }
   }
  }catch(e){
   if(!threadsRef.current.length)setLoadError(e.message||'No se pudieron cargar las conversaciones.');
   else setRefreshError(true);
   throw e;
  }
 },[router]);
 useEffect(()=>{setLoading(true);load().catch(()=>{}).finally(()=>setLoading(false));
  const t=setInterval(()=>load().catch(()=>{}),15000);return()=>clearInterval(t);},[load]);
 const customLabels=Object.fromEntries(customRoles.map(r=>[r.code,r.name]));
 const selected=threads.find(t=>t.id===active);
 const canWrite=access?.capabilities?.includes('support.write');
 const markRead=useCallback(async threadId=>{
  const thread=threadsRef.current.find(t=>t.id===threadId);
  if(!thread||!(thread.unread>0))return;
  try{
   const r=await fetch('/api/admin/support',{method:'POST',cache:'no-store',credentials:'same-origin',
    headers:{'Content-Type':'application/json','X-SPDecode-Admin-Action':'1'},
    body:JSON.stringify({action:'read',threadId})});
   if(!r.ok)return;
   setThreads(ts=>ts.map(t=>t.id===threadId?{...t,unread:0}:t));
   setUnreadTotal(v=>Math.max(0,v-(thread.unread||0)));
  }catch{}
 },[]);
 // Al abrir un hilo (y cuando llegan mensajes nuevos mientras se está viendo) se marca leído.
 useEffect(()=>{
  if(active&&selected?.unread>0)markRead(active);
 },[active,selected?.unread,selected?.messages?.length,markRead]);
 // Borrador del hilo activo: persiste en localStorage y se conserva al cambiar de hilo.
 useEffect(()=>{
  if(!active)return;
  setAnswer(readDrafts()[active]||'');setPendingImage(null);
  setEditingTitle(false);setShowSuspDetail(false);justOpenedRef.current=true;
 },[active]);
 // Solo se baja al final si Yamada ya estaba al final (o acaba de abrir el hilo).
 useEffect(()=>{
  const el=scrollerRef.current;if(!el||!selected)return;
  if(justOpenedRef.current){el.scrollTop=el.scrollHeight;justOpenedRef.current=false;return;}
  if(nearBottomRef.current)endRef.current?.scrollIntoView({block:'end'});
 },[active,selected?.messages?.length]);
 const counts={all:threads.length,open:threads.filter(x=>x.status==='open').length,
  answered:threads.filter(x=>x.status==='answered').length,closed:threads.filter(x=>x.status==='closed').length,
  unread:threads.filter(x=>(x.unread||0)>0).length,
  suspended:threads.filter(x=>isSuspended(x)).length};
 const visible=useMemo(()=>{
  const filtered=threads.filter(x=>
   (filter==='all'||(filter==='unread'?(x.unread||0)>0:filter==='suspended'?isSuspended(x):x.status===filter))&&
   (!query||[x.subject,x.name,x.username].some(v=>v?.toLowerCase().includes(query.toLowerCase()))));
  // Sin leer primero, luego por último mensaje.
  return [...filtered].sort((a,b)=>(((b.unread||0)>0)-((a.unread||0)>0))||
   (new Date(b.last_message_at).getTime()-new Date(a.last_message_at).getTime()));
 },[threads,filter,query]);
 async function mutate(body,opts={}){
  setBusy(true);setError('');setNotice('');
  try{
   const r=await fetch('/api/admin/support',{method:'POST',cache:'no-store',credentials:'same-origin',
    headers:{'Content-Type':'application/json','X-SPDecode-Admin-Action':'1'},body:JSON.stringify(body)});
   const data=await r.json().catch(()=>null);
   if(!r.ok)throw Error(errorText(data,r.status,locale==='en'?'The operation could not be saved.':'No se pudo guardar la operación.',locale));
   if(opts.clearDraft&&body.threadId){writeDraft(body.threadId,'');setAnswer('');}
   if(opts.clearImage)setPendingImage(null);
   setNotice(opts.notice||'Conversación actualizada.');
   await load();
   if(body.action==='reply')markRead(body.threadId);
  }catch(e){
   setError(e instanceof TypeError?'No se pudo conectar con el servidor. Revisa tu conexión y reintenta.':
    (e.message||'No se pudo guardar la operación.'));
  }finally{setBusy(false);}
 }
 const attachImage=async file=>{
  if(!file)return;
  setError('');
  if(!IMAGE_TYPES.has(file.type)){
   setError(t('support.imageInvalid'));return;
  }
  try{
   let blob=file;
   if(file.size>MAX_IMAGE_BYTES)blob=await shrinkImage(file);
   if(!blob||blob.size>MAX_IMAGE_BYTES){
    setError(t('support.imageTooLarge'));return;
   }
   const dataUrl=await new Promise((resolve,reject)=>{
    const reader=new FileReader();
    reader.onload=()=>resolve(reader.result);reader.onerror=reject;
    reader.readAsDataURL(blob);
   });
   setPendingImage({mimeType:blob.type,name:file.name||'imagen',
    size:blob.size,preview:dataUrl,data:String(dataUrl).split(',')[1]||''});
  }catch{setError(t('support.imageUnreadable'));}
 };
 const reply=()=>{if(selected&&(answer.trim()||pendingImage))
  mutate({threadId:selected.id,action:'reply',
    ...(answer.trim()?{message:answer.trim()}:{}),
    ...(pendingImage?{attachment:{mimeType:pendingImage.mimeType,dataBase64:pendingImage.data}}:{})},
   {clearDraft:true,clearImage:true,notice:t('support.replySent')});};
 const toggleClose=(confirmAlways=false)=>{
  if(!selected)return;
  if(selected.status!=='closed'){
   if(selected.unread>0&&!window.confirm('Este hilo tiene '+selected.unread+
    ' mensaje(s) sin leer. ¿Cerrar la conversación?'))return;
   if(confirmAlways&&!(selected.unread>0)&&!window.confirm('¿Cerrar esta conversación?'))return;
  }
  mutate({threadId:selected.id,action:selected.status==='closed'?'reopen':'close'});
 };
 const startRename=()=>{if(!selected)return;setTitleDraft(selected.subject||'');setEditingTitle(true);};
 const saveTitle=()=>{
  const subject=titleDraft.trim();
  if(subject.length<4||subject.length>100){setError('El título debe tener entre 4 y 100 caracteres.');return;}
  setEditingTitle(false);
  mutate({action:'rename',threadId:selected.id,subject},{notice:'Título actualizado.'});
 };
 const liftSuspension=()=>{
  if(!selected?.account_id)return;
  if(!window.confirm('¿Levantar la suspensión de soporte de esta cuenta?'))return;
  mutate({action:'liftSuspension',accountId:selected.account_id},{notice:'Suspensión levantada.'});
 };
 // Escalación a Ghost Developer (D5): solo el agente asignado o quien puede asignar
 // (owner/admin). El hilo queda marcado y en prioridad alta.
 // Confirmación dentro del panel (no window.confirm): el diálogo nativo
 // del navegador no se acepta en la revisión automática y el clic moría
 // en silencio sin llegar al servidor.
 const canEscalate=!!(selected&&canWrite&&!selected.escalated_at&&
  (selected.assigned_staff_id===access?.id||access?.capabilities?.includes('support.assign')));
 const requestEscalate=()=>{
  if(selected&&canEscalate)setConfirmEscalate(true);
 };
 const escalate=()=>{
  if(!selected||!canEscalate)return;
  mutate({action:'escalate',threadId:selected.id},{notice:'Conversación escalada a Ghost Developer.'});
  setConfirmEscalate(false);
 };
 const openThread=id=>{setActive(id);setConfirmEscalate(false);};
 const backToInbox=()=>{setActive('');setConfirmEscalate(false);};
 const navigateThread=dir=>{
  if(!visible.length)return;
  const i=visible.findIndex(t=>t.id===active);
  const next=visible[(i<0?(dir>0?0:visible.length-1):(i+dir+visible.length)%visible.length)];
  if(next)openThread(next.id);
 };
 useEffect(()=>{
  const focusSearch=()=>{
   if(active){backToInbox();setTimeout(()=>searchRef.current?.focus(),50);}
   else searchRef.current?.focus();
  };
  const onKey=e=>{
   const tag=e.target?.tagName;
   const editable=tag==='INPUT'||tag==='TEXTAREA'||tag==='SELECT'||e.target?.isContentEditable;
   if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();focusSearch();return;}
   if(editable)return;
   if(e.key==='/'){e.preventDefault();focusSearch();}
   else if(e.key==='Escape'){if(editingTitle)setEditingTitle(false);else if(active)backToInbox();}
   else if(e.key==='j'||e.key==='k'){e.preventDefault();navigateThread(e.key==='j'?1:-1);}
   else if((e.key==='c'||e.key==='C')&&selected){toggleClose(true);}
  };
  window.addEventListener('keydown',onKey);
  return ()=>window.removeEventListener('keydown',onKey);
 });
 const suspendedSelected=selected?isSuspended(selected):false;
 const lastAuthor=m=>m?.sender==='admin'?(m.agent?.name||'Yamada')+': ':t('support.client')+': ';
 const retryLoad=()=>{setLoading(true);setLoadError('');load().catch(()=>{}).finally(()=>setLoading(false));};
 const inbox=<section className="sp-chat-inbox sp-chat-inbox-card" aria-label={t('support.conversations')}>
  <header><h2>{t('support.conversations')}</h2><small>{t('support.total',{n:counts.all})}{unreadTotal>0?' · '+t('support.unread',{n:unreadTotal}):''}</small></header>
  <input ref={searchRef} className="sp-chat-search" value={query} onChange={e=>setQuery(e.target.value)}
   placeholder={t('support.search')} aria-label={t('support.searchLabel')}/>
  <div className="sp-chat-filters">{Object.entries({all:[t('support.filter.all'),counts.all],unread:[t('support.filter.unread'),counts.unread],
   open:[t('support.filter.open'),counts.open],answered:[t('support.filter.answered'),counts.answered],closed:[t('support.filter.closed'),counts.closed],
   suspended:[t('support.filter.suspended'),counts.suspended]}).map(([key,[label,n]])=><button type="button" key={key}
   aria-pressed={filter===key} onClick={()=>setFilter(key)}>{label} <small>{n}</small></button>)}</div>
  <div className="sp-chat-inbox-scroll">
   {loading?<div className="sp-chat-loading" role="status"><span className="sp-chat-spinner" aria-hidden="true"/>
     <p>{t('support.loading')}</p>
     <div className="sp-chat-skeleton" aria-hidden="true"><i/><i/><i/></div></div>
   :loadError?<div className="sp-chat-loading" role="alert"><p>{loadError}</p>
     <button type="button" className="button" onClick={retryLoad}>{t('common.retry')}</button></div>
   :visible.map(thread=>{
    const last=thread.messages?.[thread.messages.length-1];
    const susp=isSuspended(thread);
    return <button type="button" className={'sp-chat-thread '+((thread.unread||0)>0?'unread ':'')+(active===thread.id?'selected':'')}
     key={thread.id} onClick={()=>openThread(thread.id)}
     aria-label={(thread.name||t('support.account'))+', '+statusLabel(thread.status)+((thread.unread||0)>0?', '+t('support.unread',{n:thread.unread}):'')+(susp?', '+t('support.suspended').toLowerCase():'')}>
     <Initial name={thread.name} src={thread.avatar}/>
     <span className="sp-chat-thread-content">
      <span className="sp-chat-thread-title"><strong>{thread.name||t('support.account')}</strong>
       {(thread.unread||0)>0&&<span className="sp-chat-unread-badge" aria-hidden="true">{thread.unread>99?'99+':thread.unread}</span>}
       <time>{fullDate(thread.last_message_at,dateLocale)}</time></span>
      <span className="sp-chat-thread-subtitle">{thread.subject}</span>
      <span className="sp-chat-preview">{last?lastAuthor(last)+(last.text||(last.attachment?t('support.imageAttached'):'')):categoryLabel(thread.category)}</span>
      <span className="sp-chat-ticket-footer"><span className={'sp-chat-status '+thread.status}>{statusLabel(thread.status)}</span>
       <span className="sp-chat-chip">{categoryLabel(thread.category)}</span>
       <span className={'sp-chat-chip priority-'+(thread.priority||'normal')}>{priorityLabel(thread.priority||'normal')}</span>
       {thread.escalated_at&&<span className="sp-chat-chip">{t('support.escalated')}</span>}
       {susp&&<span className="sp-chat-suspended" title={suspensionDetail(thread.suspension)}>{suspensionLabel(thread.suspension)}</span>}
      </span>
     </span>
    </button>;
   })}
   {!loading&&!loadError&&!visible.length&&<p className="sp-chat-empty">{t('support.empty')}</p>}
  </div>
  <p className="muted sp-chat-shortcuts">{t('support.shortcuts')}</p>
 </section>;
 return <div className="sp-admin-commerce sp-support-admin">
  {selected?<div className="sp-chat-fullscreen">
   <div className="sp-chat-fullscreen-top">
    <button type="button" className="button" onClick={backToInbox}>{t('support.back')}</button>
    <span className="muted">{t('support.title')}</span>
    {unreadTotal>0&&<span className="sp-chat-unread-badge" aria-label={t('support.unread',{n:unreadTotal})}>{unreadTotal>99?'99+':unreadTotal}</span>}
   </div>
   {error&&<p className="form-message error" role="alert">{error}</p>}
   {notice&&<p className="form-message" role="status">{notice}</p>}
   {refreshError&&<p className="form-message" role="status">No se pudo actualizar. <button type="button" className="sp-chat-link-button" onClick={()=>load().catch(()=>{})}>Reintentar</button></p>}
   <section className="sp-chat-dialog sp-chat-dialog-full" aria-label={t('support.conversation')}>
    <header className="sp-chat-dialog-header">
     <Initial name={selected.name} src={selected.avatar}/>
     <div><h2>{selected.name||t('support.client')}</h2>
      {editingTitle?<span className="sp-chat-rename">
       <input value={titleDraft} maxLength={100} onChange={e=>setTitleDraft(e.target.value)} aria-label={t('support.threadTitle')} autoFocus
        onKeyDown={e=>{if(e.key==='Enter'){e.preventDefault();saveTitle();}if(e.key==='Escape')setEditingTitle(false);}}/>
       <button type="button" className="button primary" disabled={busy||titleDraft.trim().length<4||titleDraft.trim().length>100} onClick={saveTitle}>{t('support.save')}</button>
       <button type="button" className="button" onClick={()=>setEditingTitle(false)}>{t('support.cancel')}</button>
      </span>:
      <p>{selected.username?'@'+selected.username+' · ':''}{selected.subject} <button type="button" className="sp-chat-rename-btn" onClick={startRename} title={t('support.editTitle')} aria-label={t('support.editTitle')}>✎</button></p>}
     </div>
     <span className={'sp-chat-status '+selected.status}>{statusLabel(selected.status)}</span>
     <span className="sp-chat-chip">{categoryLabel(selected.category)}</span>
     <span className={'sp-chat-chip priority-'+(selected.priority||'normal')}>{priorityLabel(selected.priority||'normal')}</span>
     {selected.assigned_name&&<span className="sp-chat-chip">{selected.assigned_name} · {selected.assignedOnline?t('support.online'):t('support.offline')}</span>}
     {selected.escalated_at&&<span className="sp-chat-chip">{t('support.escalated')}</span>}
     {suspendedSelected&&<button type="button" className="sp-chat-suspended" title={suspensionDetail(selected.suspension)}
       aria-label={suspensionDetail(selected.suspension)} onClick={()=>setShowSuspDetail(v=>!v)}>{suspensionLabel(selected.suspension)}</button>}
     {suspendedSelected&&canWrite&&<button type="button" className="button" disabled={busy} onClick={liftSuspension}>{t('support.liftSuspension')}</button>}
     {selected.account_id&&<Link className="sp-chat-client-link" href={'/admin/users?q='+encodeURIComponent(selected.account_id)}>{t('support.viewClient')}</Link>}
    </header>
    {suspendedSelected&&showSuspDetail&&<div className="sp-chat-suspension-detail" role="status">
     <span>{suspensionDetail(selected.suspension)}</span>
     <span>La suspensión solo bloquea al cliente: puedes seguir respondiendo.</span>
    </div>}
    <div className="sp-chat-message-scroller" ref={scrollerRef} role="log" aria-live="polite"
     onScroll={e=>{const el=e.currentTarget;nearBottomRef.current=el.scrollHeight-el.scrollTop-el.clientHeight<90;}}>
     {selected.messages?.map(m=>m.sender==='admin'?<div key={m.id} className="sp-chat-bubble-row outgoing">
      <div className="sp-chat-bubble outgoing">
       <strong><SenderLabel message={m} customLabels={customLabels}/></strong>
       {m.text&&<p>{m.text}</p>}
       <AttachmentImage attachment={m.attachment}/>
       <time>{new Date(m.at).toLocaleString(dateLocale,{hour:'2-digit',minute:'2-digit'})}</time>
      </div>
      <span className="sp-chat-bubble-avatar"><Initial name={m.agent?.name||'Yamada'} src={m.agent?.avatar}/></span>
     </div>:<div key={m.id} className="sp-chat-bubble incoming">
      <strong><SenderLabel message={m} customLabels={customLabels}/></strong>
      {m.text&&<p>{m.text}</p>}
      <AttachmentImage attachment={m.attachment}/>
      <time>{new Date(m.at).toLocaleString(dateLocale,{hour:'2-digit',minute:'2-digit'})}</time>
     </div>)}
     <div ref={endRef}/>
    </div>
    {selected.status!=='closed'?<div>
     {pendingImage&&<div className="sp-support-image-pending" role="status">
      <img src={pendingImage.preview} alt=""/>
      <span>{pendingImage.name} · {Math.max(1,Math.round(pendingImage.size/1024))} KB
       <small>{t('support.imageReady')} · {pendingImage.mimeType}</small></span>
      <button type="button" className="button" disabled={busy}
       onClick={()=>setPendingImage(null)}>{t('support.imageRemove')}</button>
     </div>}
     <div className="sp-chat-compose">
     <input ref={fileRef} type="file" accept="image/jpeg,image/png,image/webp"
      style={{display:'none'}} aria-label={t('support.imageAttach')}
      onChange={e=>{attachImage(e.target.files?.[0]);e.target.value='';}}/>
     <button type="button" className="sp-chat-send" disabled={busy}
      aria-label={t('support.imageAttach')} title={t('support.imageAttachTitle')}
      onClick={()=>fileRef.current?.click()}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="21" height="21"
       aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/>
       <circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/></svg>
     </button>
     <textarea value={answer} onChange={e=>{setAnswer(e.target.value);writeDraft(selected.id,e.target.value);}} maxLength={4000}
      rows={1} placeholder={t('support.writeMessage')} aria-label={t('support.replyLabel')}
      onPaste={e=>{const file=[...(e.clipboardData?.files||[])]
        .find(f=>IMAGE_TYPES.has(f.type));if(file){e.preventDefault();attachImage(file);}}}
      onKeyDown={e=>{if(e.key==='Enter'&&(!e.shiftKey||e.ctrlKey||e.metaKey)){e.preventDefault();reply();}}}/>
     <button type="button" className="sp-chat-send" disabled={(!answer.trim()&&!pendingImage)||busy}
      aria-label={t('support.sendReply')} title={t('support.sendReply')} onClick={reply}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="21" height="21"
       aria-hidden="true"><path d="M22 2L11 13M22 2l-7 20-4-9-9-4z"/></svg>
     </button>
     </div>
    </div>:<div className="sp-chat-closed">{t('support.closedNote')}</div>}
    {canWrite&&<footer className="sp-chat-footer">
     <button className="button" type="button" disabled={busy} onClick={()=>toggleClose(false)}>
      {selected.status==='closed'?t('support.reopenConversation'):t('support.closeConversation')}
     </button>
     {canEscalate&&(confirmEscalate?<span className="muted">¿Escalar esta conversación a Ghost Developer? La verá marcada y en prioridad alta.
      <button className="button" type="button" disabled={busy} onClick={escalate}>Sí, escalar</button>
      <button className="button" type="button" disabled={busy} onClick={()=>setConfirmEscalate(false)}>Cancelar</button>
     </span>:<button className="button" type="button" disabled={busy} onClick={requestEscalate}>
      {t('support.escalate')}
     </button>)}
    </footer>}
   </section>
   <p className="muted sp-chat-shortcuts">{t('support.shortcuts')}</p>
  </div>:<>
   <section className="sp-admin-commerce-hero"><div>
    <span className="sp-admin-commercial-kicker">{t('support.heroKicker')}</span>
    <h2>{t('support.heroTitle')}</h2>
    <p>{t('support.heroText')}</p>
   </div><div className="sp-chat-hero-pills">
    {unreadTotal>0&&<span className="sp-support-pill sp-support-pill-unread">{t('support.unread',{n:unreadTotal})}</span>}
    <span className="sp-support-pill">{t('support.pendingCount',{n:counts.open})}</span>
   </div></section>
   {error&&<p className="form-message error" role="alert">{error}</p>}
   {notice&&<p className="form-message" role="status">{notice}</p>}
   {refreshError&&<p className="form-message" role="status">No se pudo actualizar. <button type="button" className="sp-chat-link-button" onClick={()=>load().catch(()=>{})}>Reintentar</button></p>}
   {inbox}
  </>}
 </div>;
}
