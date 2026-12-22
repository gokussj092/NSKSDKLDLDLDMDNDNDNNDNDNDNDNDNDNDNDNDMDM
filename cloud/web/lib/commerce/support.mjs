import {randomBytes,randomUUID,createCipheriv,createDecipheriv,createHash} from 'node:crypto';
import {database,transaction} from './db.mjs';
import {recordAccountNotice,pushAccountNotice} from './account-notices.mjs';
import {recordAdminNotice,pushAdminRecipientNotice} from './admin-notices.mjs';
import {avatarInput} from './profile.mjs';
import {staffPresenceOnline} from './staff-presence.mjs';
import {fail} from './config.mjs';
import {parseSupportAttachment,encryptSupportAttachment,
 decryptSupportAttachment} from './support-attachment.mjs';

const UUID=/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const CATEGORIES=new Set(['technical','apk','payments','account','other']);
function secret(env=process.env){
  const raw=env.SPDECODE_SUPPORT_ENCRYPTION_KEY||'';
  if(!/^[a-f0-9]{64}$/i.test(raw))fail('SUPPORT_NOT_CONFIGURED',503);
  return Buffer.from(raw,'hex');
}
function encryptText(thread,id,kind,value,env){
  const nonce=randomBytes(12),c=createCipheriv('aes-256-gcm',secret(env),nonce);
  c.setAAD(Buffer.from(thread+'|'+id+'|'+kind));
  const ct=Buffer.concat([c.update(value,'utf8'),c.final()]);
  return 'v1.'+[nonce,c.getAuthTag(),ct].map(v=>v.toString('base64url')).join('.');
}
export function encryptMessage(thread,id,kind,value,{env=process.env}={}){
  if(typeof value!=='string'||!value.trim()||Buffer.byteLength(value,'utf8')>4096)
    fail('INVALID_MESSAGE',400);
  return encryptText(thread,id,kind,value.trim(),env);
}
// Image-only messages keep a non-null ciphertext (encrypted empty text) so
// old clients and a rolled-back server still list the thread: they render
// an empty bubble, new clients render the attachment metadata instead.
const encryptOptionalText=(thread,id,kind,text,env)=>
  text?encryptMessage(thread,id,kind,text,{env}):encryptText(thread,id,kind,'',env);
export function decryptMessage(row,{env=process.env}={}){
  const [version,n,t,c]=row.ciphertext.split('.');
  if(version!=='v1')fail('SUPPORT_MESSAGE_UNAVAILABLE',503);
  try{
    const d=createDecipheriv('aes-256-gcm',secret(env),Buffer.from(n,'base64url'));
    d.setAAD(Buffer.from(row.thread_id+'|'+row.id+'|'+row.sender_kind));
    d.setAuthTag(Buffer.from(t,'base64url'));
    return Buffer.concat([d.update(Buffer.from(c,'base64url')),d.final()]).toString('utf8');
  }catch{fail('SUPPORT_MESSAGE_UNAVAILABLE',503);}
}
function messageRow(row,env,viewer='user'){
  return {id:row.id,sender:row.sender_kind,text:decryptMessage(row,{env}),at:row.created_at,
    ...(row.attachment_id?{attachment:{id:row.attachment_id,
      mimeType:row.attachment_mime_type,byteSize:row.attachment_byte_size,
      width:row.attachment_width,height:row.attachment_height,
      url:(viewer==='admin'?'/api/admin/support?attachment=':
        '/api/support?attachment=')+row.attachment_id}}:{}),
    ...(row.sender_kind==='admin'?{agent:{
      name:row.agent_role==='owner'?'Ghost Developer':row.agent_name||'SP-DECODE',
      role:row.agent_role||'support',
      avatar:row.agent_avatar??null
    }}:{})};
}
async function supportMessageRows(db,threadId,{after=null,limit=150}={}){
  // Resolve the current photo by immutable author id. Keep the stored
  // name/role/avatar snapshots intact for audit and deleted staff accounts.
  const head=`SELECT m.id,m.thread_id,m.sender_kind,m.ciphertext,m.created_at,
    m.agent_name,m.agent_role,`;
  const tail=`
    CASE WHEN a.id IS NOT NULL THEN a.avatar ELSE m.agent_avatar END AS agent_avatar
    FROM spdecode_shop.support_messages m
    LEFT JOIN spdecode_shop.staff_accounts a ON a.id::text=m.agent_id`;
  // Differential cursor: only rows strictly after (created_at,id) of the
  // client's last seen message. Tuple comparison keeps same-timestamp
  // messages from being skipped or repeated.
  const order=after?`
    WHERE m.thread_id=$1 AND (m.created_at,m.id)>($2::timestamptz,$3::uuid)
    ORDER BY m.created_at ASC,m.id ASC LIMIT ${limit}`:`
    WHERE m.thread_id=$1 ORDER BY m.created_at ASC,m.id ASC LIMIT ${limit}`;
  const params=after?[threadId,after.created_at,after.id]:[threadId];
  try{
    return (await db.query(head+`
    att.id AS attachment_id,att.mime_type AS attachment_mime_type,
    att.byte_size AS attachment_byte_size,att.width AS attachment_width,
    att.height AS attachment_height,`+tail+`
    LEFT JOIN spdecode_shop.support_attachments att ON att.message_id=m.id`+
    order,params)).rows;
  }catch(e){
    // Migration 019 not applied yet (the VPS updater deploys code without
    // running commerce migrations): degrade to the pre-019 text-only
    // listing instead of breaking both inboxes with 42P01. Any other
    // missing relation still fails on the retry and propagates.
    if(e?.code!=='42P01'||!/support_attachments/.test(e.message||''))throw e;
    return (await db.query(head+tail+order,params)).rows;
  }
}
function shareSupportAvatars(inbox){
  // Opt-in wire format: send each image once, rather than repeating a
  // 40–115 KB photo on every old message whenever the profile changes.
  const avatars={};
  for(const thread of inbox.threads){
    for(const agent of [thread.agent,...thread.messages.map(m=>m.agent)]){
      if(!agent)continue;
      const avatar=agent.avatar;
      delete agent.avatar;
      agent.avatarRef=null;
      if(typeof avatar==='string'&&avatar.trim()){
        const ref=createHash('sha256').update(avatar).digest('hex');
        avatars[ref]=avatar;agent.avatarRef=ref;
      }
    }
  }
  return {...inbox,avatarFormat:'shared-v1',avatars};
}
// Last read position per actor (user account or staff id). Threads with no row
// count every opposite-side message as unread.
async function readTimes(db,readerKind,readerId){
  const rows=(await db.query(`SELECT thread_id,read_at
    FROM spdecode_shop.support_thread_reads
    WHERE reader_kind=$1 AND reader_id=$2`,[readerKind,readerId])).rows;
  return new Map(rows.map(r=>[r.thread_id,new Date(r.read_at).getTime()]));
}
export async function markSupportThreadRead(threadId,reader,{db=database()}={}){
  if(!UUID.test(threadId)||!reader||!['user','staff'].includes(reader.kind)||
     typeof reader.id!=='string'||!reader.id)fail('INVALID_REQUEST');
  const row=(await db.query(`SELECT id,account_id,assigned_staff_id
    FROM spdecode_shop.support_threads WHERE id=$1`,[threadId])).rows[0];
  if(!row)fail('SUPPORT_NOT_FOUND',404);
  if(reader.kind==='user'&&row.account_id!==reader.id)fail('SUPPORT_NOT_FOUND',404);
  if(reader.kind==='staff'&&!reader.canSeeAll&&row.assigned_staff_id!==reader.id)
    fail('SUPPORT_NOT_ASSIGNED',403);
  await db.query(`INSERT INTO spdecode_shop.support_thread_reads
    (thread_id,reader_kind,reader_id,read_at) VALUES($1,$2,$3,now())
    ON CONFLICT(thread_id,reader_kind,reader_id) DO UPDATE SET read_at=now()`,
    [threadId,reader.kind,reader.id]);
  return {read:true};
}
async function rate(accountId,db){
  const n=(await db.query(`INSERT INTO spdecode_shop.support_limits(account_id,messages)
    VALUES($1,1) ON CONFLICT(account_id) DO UPDATE SET
      messages=CASE WHEN spdecode_shop.support_limits.window_start<now()-interval '15 minutes'
        THEN 1 ELSE spdecode_shop.support_limits.messages+1 END,
      window_start=CASE WHEN spdecode_shop.support_limits.window_start<now()-interval '15 minutes'
        THEN now() ELSE spdecode_shop.support_limits.window_start END
    RETURNING messages`,[accountId])).rows[0]?.messages;
  if(!Number.isInteger(n)||n>20)fail('SUPPORT_RATE_LIMITED',429);
}
// Anti-spam (D9-D11): one active suspension per account at most; a suspension
// only blocks creating threads and sending messages, never the rest of the
// account. Expired or lifted rows stay for audit and prior counts.
const SUSPENSION_REASON='too_many_tickets';
const SUSPENSION_TICKETS_PER_DAY=4;
const SUSPENSION_DURATION='1 hour';
export async function activeSuspension(db,accountId){
  const row=(await db.query(`SELECT id,reason,suspended_until
    FROM spdecode_shop.support_suspensions
    WHERE account_id=$1 AND lifted_at IS NULL AND suspended_until>now()
    ORDER BY suspended_until DESC LIMIT 1`,[accountId])).rows[0];
  return row||null;
}
const suspensionView=row=>row?{suspendedUntil:new Date(row.suspended_until).toISOString(),
  reason:row.reason}:null;
async function requireNoSuspension(db,accountId){
  const row=await activeSuspension(db,accountId);
  if(row)fail('SUPPORT_SUSPENDED',429,{suspendedUntil:new Date(row.suspended_until).toISOString()});
}
// Auto-assignment (D5): every new thread goes to the staff account named
// SPDECODE_SUPPORT_AUTO_ASSIGN_NAME (default 'Yamada'), case-insensitive,
// when that account exists, is enabled and can do support work. Support role
// wins over admin/moderator. Returns the staff id or null; null is not an
// error (the account is created later by the owner) and leaves the thread
// unassigned so limited staff can still see it in the admin list.
export async function findAutoAssignStaffId(db,env=process.env){
  const name=(env.SPDECODE_SUPPORT_AUTO_ASSIGN_NAME||'Yamada').trim()||'Yamada';
  const row=(await db.query(`SELECT a.id FROM spdecode_shop.staff_accounts a
    LEFT JOIN spdecode_shop.staff_custom_roles c ON c.code=a.role
    WHERE a.enabled=true AND lower(a.display_name)=lower($1)
      AND (a.role IN ('admin','support','moderator') OR
           (c.enabled=true AND c.permissions @> ARRAY['support.write']::text[]))
    ORDER BY CASE WHEN a.role='support' THEN 0 ELSE 1 END, a.created_at ASC
    LIMIT 1`,[name])).rows[0];
  return row?.id||null;
}
// Public queue signal for Yamada's instant support watcher (hook): how many
// threads assigned to Yamada are waiting for her reply, i.e. their latest
// message is from the user and they are not closed. Returns a bare count —
// never thread ids, account ids or names. Used by GET /api/support/queue-
// status. Read-only: unlike the list endpoints it never closes threads.
export async function countPendingSupport({db=database(),env=process.env}={}){
 const staffId=await findAutoAssignStaffId(db,env);
 if(!staffId)return 0;
 const rows=(await db.query(`SELECT COUNT(*)::integer AS n
   FROM spdecode_shop.support_threads t
   JOIN (SELECT DISTINCT ON (thread_id) thread_id,sender_kind
     FROM spdecode_shop.support_messages
     ORDER BY thread_id,created_at DESC,id DESC) last ON last.thread_id=t.id
   WHERE t.assigned_staff_id=$1 AND t.status<>'closed' AND last.sender_kind='user'`,
   [staffId])).rows;
 return rows[0]?.n??0;
}
// Single open ticket (D4): close every other non-closed thread of the account.
async function closeOtherThreads(client,accountId){
  await client.query(`UPDATE spdecode_shop.support_threads SET status='closed'
    WHERE account_id=$1 AND status<>'closed'`,[accountId]);
}
// Inactivity close (D4): a thread closes after 1 hour without a user reply,
// i.e. only when the last message is from staff. Lazy evaluation: there are
// no background jobs on this server, so callers run it on list.
export async function closeInactiveThreads(db){
  await db.query(`UPDATE spdecode_shop.support_threads t SET status='closed'
    FROM (SELECT DISTINCT ON (thread_id) thread_id,sender_kind
      FROM spdecode_shop.support_messages
      ORDER BY thread_id,created_at DESC,id DESC) last
    WHERE t.id=last.thread_id AND t.status<>'closed'
      AND t.last_message_at<now()-interval '1 hour'
      AND last.sender_kind='admin'`);
}
function validateText(text,max=4096){
  if(typeof text!=='string'||!text.trim()||Buffer.byteLength(text,'utf8')>max||
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text))fail('INVALID_MESSAGE');
  return text.trim();
}
// Text stays required exactly as before unless one image is attached, in
// which case it may be omitted/empty. Returns {text,image|null}.
function messageContent(input){
  const image=input?.attachment===undefined?null:parseSupportAttachment(input.attachment);
  if(input?.message===undefined||input?.message===null||
     (typeof input?.message==='string'&&!input.message.trim())){
    if(!image)fail('INVALID_MESSAGE');
    return {text:'',image};
  }
  return {text:validateText(input.message),image};
}
// Migration 019 DDL, kept identical to sql/019_support_attachments.sql.
// The VPS updater deploys code without running commerce migrations, so the
// first image insert creates the table itself instead of failing with
// 42P01; IF NOT EXISTS makes this a no-op once the migration has run.
export const SUPPORT_ATTACHMENTS_DDL=`CREATE TABLE IF NOT EXISTS spdecode_shop.support_attachments (
 id uuid PRIMARY KEY,
 message_id uuid NOT NULL UNIQUE
   REFERENCES spdecode_shop.support_messages(id) ON DELETE CASCADE,
 thread_id uuid NOT NULL
   REFERENCES spdecode_shop.support_threads(id) ON DELETE CASCADE,
 mime_type varchar(16) NOT NULL
   CHECK(mime_type IN ('image/jpeg','image/png','image/webp')),
 byte_size integer NOT NULL CHECK(byte_size BETWEEN 1 AND 2097152),
 width integer NOT NULL CHECK(width BETWEEN 1 AND 8192),
 height integer NOT NULL CHECK(height BETWEEN 1 AND 8192),
 sha256 char(64) NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'),
 nonce bytea NOT NULL CHECK(octet_length(nonce)=12),
 auth_tag bytea NOT NULL CHECK(octet_length(auth_tag)=16),
 ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 1 AND 2097152),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS support_attachments_thread
 ON spdecode_shop.support_attachments(thread_id,created_at ASC,id ASC);`;
// No REVOKE here: the migration keeps it, a freshly created table grants
// PUBLIC nothing by default, and revoking as a non-owner role would fail
// the whole insert on databases where 019 already ran under another role.
export async function ensureSupportAttachmentsTable(client){
  // Serialize concurrent first inserts inside their transactions so two
  // simultaneous CREATE TABLE IF NOT EXISTS cannot race on pg_class.
  await client.query(`SELECT pg_advisory_xact_lock(
    hashtext('spdecode_support_attachments_019'))`);
  // One statement per query: extended-protocol drivers (and PGlite in
  // tests) reject multi-statement strings with 42601.
  for(const statement of SUPPORT_ATTACHMENTS_DDL.split(';')){
    if(statement.trim())await client.query(statement);
  }
}
export async function insertAttachment(client,threadId,messageId,image,env,viewer='user'){
  if(!image)return null;
  const id=randomUUID();
  const encrypted=encryptSupportAttachment(secret(env),
    {threadId,messageId,attachmentId:id},image);
  try{
    await ensureSupportAttachmentsTable(client);
    await client.query(`INSERT INTO spdecode_shop.support_attachments
    (id,message_id,thread_id,mime_type,byte_size,width,height,sha256,nonce,auth_tag,ciphertext)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
    [id,messageId,threadId,image.mimeType,image.byteSize,image.width,image.height,
     image.sha256,encrypted.nonce,encrypted.authTag,encrypted.ciphertext]);
  }catch(e){
    // Explicit code for the client; the log carries only the PostgreSQL
    // SQLSTATE/constraint identifiers, never the message (it can embed
    // values), ids, or image data.
    console.error('[support] attachment insert failed',{
      pgCode:/^[0-9A-Z]{5}$/.test(e?.code||'')?e.code:'UNKNOWN',
      constraint:/^[a-z0-9_]{1,63}$/.test(e?.constraint||'')?e.constraint:null});
    fail('SUPPORT_ATTACHMENT_UNAVAILABLE',503);
  }
  return {id,mimeType:image.mimeType,byteSize:image.byteSize,
    width:image.width,height:image.height,
    url:(viewer==='admin'?'/api/admin/support?attachment=':
      '/api/support?attachment=')+id};
}
// Download one attachment. The thread owner may read their own images; any
// staff account with support.read may read any thread's images (Pedro: all
// of support can see them, not only the assigned agent). Everyone else gets
// the same 404 as a missing id, so ids cannot be probed across accounts.
export async function getSupportAttachment(attachmentId,reader,{db=database(),env=process.env}={}){
  secret(env);
  if(!UUID.test(attachmentId)||!reader||typeof reader.id!=='string'||!reader.id||
     !['user','staff'].includes(reader.kind))fail('SUPPORT_NOT_FOUND',404);
  if(reader.kind==='staff'&&reader.canRead!==true)fail('FORBIDDEN',403);
  let row;
  try{
    row=(await db.query(`SELECT att.id,att.message_id,att.thread_id,att.mime_type,
      att.byte_size,att.width,att.height,att.sha256,att.nonce,att.auth_tag,att.ciphertext,
      t.account_id
    FROM spdecode_shop.support_attachments att
    JOIN spdecode_shop.support_threads t ON t.id=att.thread_id
    WHERE att.id=$1`,[attachmentId])).rows[0];
  }catch(e){
    // Pre-019 database: no attachment can exist, so this is a plain 404.
    if(e?.code!=='42P01'||!/support_attachments/.test(e.message||''))throw e;
    fail('SUPPORT_NOT_FOUND',404);
  }
  if(!row||(reader.kind==='user'&&row.account_id!==reader.id))
    fail('SUPPORT_NOT_FOUND',404);
  return {id:row.id,mimeType:row.mime_type,byteSize:row.byte_size,
    width:row.width,height:row.height,
    bytes:decryptSupportAttachment(secret(env),row)};
}
export async function createSupportThread(accountId,input,{db=database(),env=process.env,noticeRoot}={}){
  secret(env);
  const category=input?.category,subject=input?.subject;
  if(!CATEGORIES.has(category)||typeof subject!=='string'||subject.trim().length<4||
      subject.trim().length>100||!input||
      Object.keys(input).some(k=>!['category','subject','message','attachment'].includes(k)))fail('INVALID_REQUEST');
  const {text,image}=messageContent(input);
  await requireNoSuspension(db,accountId);
  await rate(accountId,db);
  const result=await transaction(async client=>{
    const account=await client.query('SELECT id FROM shop_user WHERE id=$1 FOR UPDATE',[accountId]);
    if(!account.rowCount)fail('SIGN_IN_REQUIRED',401);
    await closeOtherThreads(client,accountId);
    const active=(await client.query(`SELECT COUNT(*)::integer AS n
      FROM spdecode_shop.support_threads WHERE account_id=$1 AND status<>'closed'`,[accountId])).rows[0]?.n;
    if(active>=10)fail('SUPPORT_THREADS_LIMIT',429);
    const today=(await client.query(`SELECT COUNT(*)::integer AS n
      FROM spdecode_shop.support_threads WHERE account_id=$1
      AND created_at AT TIME ZONE 'UTC'>=date_trunc('day',now() AT TIME ZONE 'UTC')`,[accountId])).rows[0]?.n??0;
    const assignedStaffId=await findAutoAssignStaffId(client,env);
    const id=randomUUID(),msg=randomUUID();
    await client.query(`INSERT INTO spdecode_shop.support_threads(id,account_id,category,subject,assigned_staff_id)
      VALUES($1,$2,$3,$4,$5)`,[id,accountId,category,subject.trim(),assignedStaffId]);
    await client.query(`INSERT INTO spdecode_shop.support_messages(id,thread_id,sender_kind,ciphertext)
      VALUES($1,$2,'user',$3)`,[msg,id,encryptOptionalText(id,msg,'user',text,env)]);
    const attachment=await insertAttachment(client,id,msg,image,env);
    let suspendedUntil=null;
    if(today+1>=SUSPENSION_TICKETS_PER_DAY){
      suspendedUntil=(await client.query(`INSERT INTO spdecode_shop.support_suspensions
        (account_id,reason,suspended_until) VALUES($1,$2,now()+$3::interval)
        RETURNING suspended_until`,[accountId,SUSPENSION_REASON,SUSPENSION_DURATION])).rows[0].suspended_until;
    }
    return {id,created:true,assignedStaffId,...(attachment?{attachment}:{}),
      ...(suspendedUntil?{suspendedUntil:new Date(suspendedUntil).toISOString()}:{})};
  },db);
  // Best-effort notice: the durable feed is the channel the owner reads
  // in the panel and the Admin app (Notices). A missing or misconfigured
  // notice store must never fail the thread creation itself, and the
  // deterministic id keeps follow-up messages from duplicating it.
  await publishNewSupportMessageNotice(result.id,{db,env}).catch(()=>{});
  const delta=await mutationDelta(accountId,result.id,
    (await supportMessageRows(db,result.id).catch(()=>[]))[0]?.id,{db,env});
  if(delta.thread)delta.thread={...delta.thread,
    messages:(await supportMessageRows(db,result.id).catch(()=>[]))
      .map(row=>messageRow(row,env))};
  return {...result,...delta};
}
export async function sendSupportMessage(accountId,threadId,input,{db=database(),env=process.env,noticeRoot}={}){
  secret(env);
  if(!UUID.test(threadId)||!input||typeof input!=='object'||Array.isArray(input)||
     Object.keys(input).some(k=>!['message','attachment'].includes(k)))fail('INVALID_REQUEST');
  const {text,image}=messageContent(input);
  await requireNoSuspension(db,accountId);
  await rate(accountId,db);
  const result=await transaction(async client=>{
    const row=(await client.query(`SELECT id,status FROM spdecode_shop.support_threads
      WHERE id=$1 AND account_id=$2 FOR UPDATE`,[threadId,accountId])).rows[0];
    if(!row)fail('SUPPORT_NOT_FOUND',404);
    if(row.status==='closed')fail('SUPPORT_THREAD_CLOSED',409);
    const id=randomUUID();
    await client.query(`INSERT INTO spdecode_shop.support_messages(id,thread_id,sender_kind,ciphertext)
      VALUES($1,$2,'user',$3)`,[id,threadId,encryptOptionalText(threadId,id,'user',text,env)]);
    const attachment=await insertAttachment(client,threadId,id,image,env);
    await client.query(`UPDATE spdecode_shop.support_threads SET status='open',
      last_message_at=now() WHERE id=$1`,[threadId]);
    return {sent:true,id,...(attachment?{attachment}:{})};
  },db);
  // Best-effort notice, same as thread creation: a failing notice store
  // must never discard a message the user already sent.
  await publishNewSupportMessageNotice(threadId,{db,env}).catch(()=>{});
  return {...result,
    ...await mutationDelta(accountId,threadId,result.id,{db,env})};
}
// --- Differential sync cursor (POST action:"sync"/"unread") ---
// The cursor is opaque to the client: per thread it carries a short
// fingerprint of everything the summary shows (status, subject,
// category, last_message_at, unread, staffReadAt, agent name/role/
// avatar, agentOnline) plus the last message id the client holds, and
// the suspension state. Comparing fingerprints detects renames,
// assignments, closes, read receipts and presence changes that never
// bump last_message_at, without any server-side cursor storage or
// migration. Only changed summaries and messages after the client's
// last id travel in a delta; the full inbox stays the initial load.
const isoOf=value=>value==null?null:new Date(value).toISOString();
function threadFingerprint(summary){
 const agent=summary.agent;
 return createHash('sha256').update(JSON.stringify([
  summary.status,summary.subject,summary.category,
  isoOf(summary.last_message_at),summary.unread,summary.staffReadAt??null,
  agent?.name??null,agent?.role??null,
  agent?.avatar?createHash('sha256').update(agent.avatar).digest('hex'):null,
  summary.agentOnline===true])).digest('hex').slice(0,16);
}
export function encodeSupportCursor(state){
 return Buffer.from(JSON.stringify({v:1,
  s:state.suspension?.suspendedUntil??null,
  t:state.threads.map(t=>[t.id,threadFingerprint(t),t.lastMessageId??null])}),
  'utf8').toString('base64url');
}
export function decodeSupportCursor(cursor){
 if(typeof cursor!=='string'||cursor.length<8||cursor.length>16384)return null;
 try{
  const data=JSON.parse(Buffer.from(cursor,'base64url').toString('utf8'));
  if(!data||data.v!==1||!Array.isArray(data.t)||data.t.length>50||
     !(data.s===null||typeof data.s==='string'))return null;
  const threads=new Map();
  for(const entry of data.t){
   if(!Array.isArray(entry)||entry.length!==3||!UUID.test(entry[0])||
      !/^[0-9a-f]{16}$/.test(entry[1])||
      !(entry[2]===null||UUID.test(entry[2])))return null;
   threads.set(entry[0],{fingerprint:entry[1],lastMessageId:entry[2]});
  }
  return {suspensionUntil:data.s,threads};
 }catch{return null;}
}
/** Summary state for sync/unread: no message bodies, no decryption. */
export async function userSupportState(accountId,
    {db=database(),env=process.env,redis=null}={}){
 secret(env);
 const rows=(await db.query(`SELECT t.id,t.subject,t.category,t.status,
    t.last_message_at,t.assigned_staff_id,
    a.display_name AS assigned_agent_name,a.role AS assigned_agent_role,
    a.avatar AS assigned_agent_avatar,
    last.id AS last_message_id,
    (SELECT MAX(r.read_at) FROM spdecode_shop.support_thread_reads r
      WHERE r.thread_id=t.id AND r.reader_kind='staff') AS staff_read_at,
    (SELECT COUNT(*)::integer FROM spdecode_shop.support_messages m
      LEFT JOIN spdecode_shop.support_thread_reads r
        ON r.thread_id=t.id AND r.reader_kind='user' AND r.reader_id=$1
      WHERE m.thread_id=t.id AND m.sender_kind='admin'
        AND (r.read_at IS NULL OR m.created_at>r.read_at)) AS unread
  FROM spdecode_shop.support_threads t
  LEFT JOIN spdecode_shop.staff_accounts a ON a.id=t.assigned_staff_id
  LEFT JOIN LATERAL (SELECT id FROM spdecode_shop.support_messages
    WHERE thread_id=t.id ORDER BY created_at DESC,id DESC LIMIT 1) last ON true
  WHERE t.account_id=$1 ORDER BY t.last_message_at DESC LIMIT 50`,
  [accountId])).rows;
 const presence=await staffPresenceOnline(redis,rows.map(r=>r.assigned_staff_id));
 const suspension=suspensionView(await activeSuspension(db,accountId));
 const threads=rows.map(row=>{
  const {assigned_staff_id:assignedStaffId,assigned_agent_name:name,
   assigned_agent_role:role,assigned_agent_avatar:avatar,
   last_message_id:lastMessageId,staff_read_at:staffReadAt,...rest}=row;
  return {...rest,agent:name?{name,role,avatar:avatar??null}:null,
   agentOnline:presence.get(assignedStaffId)??false,
   staffReadAt:staffReadAt?isoOf(staffReadAt):null,
   lastMessageId:lastMessageId??null};
 });
 return {threads,suspension,
  unreadTotal:threads.reduce((n,t)=>n+t.unread,0)};
}
const publicSummary=({lastMessageId,...summary})=>summary;
/** Lightweight unread counter for the drawer badge (action:"unread"). */
export async function supportUnread(accountId,options={}){
 const state=await userSupportState(accountId,options);
 return {unreadTotal:state.unreadTotal,cursor:encodeSupportCursor(state)};
}
async function deltaMessages(db,env,threadId,lastMessageId){
 let after=null;
 if(lastMessageId)after=(await db.query(
  `SELECT id,created_at FROM spdecode_shop.support_messages
   WHERE id=$1 AND thread_id=$2`,[lastMessageId,threadId])).rows[0]||null;
 const rows=await supportMessageRows(db,threadId,
  after?{after,limit:150}:{limit:150});
 return rows.map(row=>({...messageRow(row,env),threadId}));
}
/**
 * Real-time differential sync (POST action:"sync"): holds up to waitMs
 * (max 25 s) until something changes for this account, then returns
 * only changed thread summaries plus messages newer than the cursor.
 * No cursor / invalid cursor -> {reset:true} with the full inbox, so
 * the client resyncs in one request. The GET summary/thread
 * differential routes keep working unchanged alongside this.
 */
export async function syncUserSupport(accountId,{cursor=null,waitMs=0}={},
    {db=database(),env=process.env,redis=null,sharedAvatars=false,
     sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms))}={}){
 secret(env);
 const known=decodeSupportCursor(cursor);
 if(!known){
  const inbox=await listUserSupport(accountId,{db,env,redis,sharedAvatars});
  return {reset:true,...inbox};
 }
 const wait=Number.isSafeInteger(waitMs)
  ?Math.min(25_000,Math.max(0,waitMs)):0;
 const deadline=Date.now()+wait;
 let lastCloseCheck=0;
 for(;;){
  if(Date.now()-lastCloseCheck>=10_000){
   await closeInactiveThreads(db);lastCloseCheck=Date.now();
  }
  const state=await userSupportState(accountId,{db,env,redis});
  const changed=state.threads.filter(thread=>{
   const prior=known.threads.get(thread.id);
   return !prior||prior.fingerprint!==threadFingerprint(thread);
  });
  const deletedThreadIds=[...known.threads.keys()]
   .filter(id=>!state.threads.some(t=>t.id===id));
  const suspensionChanged=
   (state.suspension?.suspendedUntil??null)!==known.suspensionUntil;
  if(changed.length||deletedThreadIds.length||suspensionChanged||
     Date.now()>=deadline){
   const messages=[];
   for(const thread of changed){
    const prior=known.threads.get(thread.id);
    if(prior&&prior.lastMessageId===thread.lastMessageId)continue;
    messages.push(...await deltaMessages(db,env,thread.id,
     prior?.lastMessageId??null));
   }
   const result={cursor:encodeSupportCursor(state),
    threads:changed.map(publicSummary),messages,deletedThreadIds,
    unreadTotal:state.unreadTotal,suspension:state.suspension};
   if(!sharedAvatars)return result;
   const shared=shareSupportAvatars({threads:result.threads.map(summary=>
    ({...summary,messages:result.messages.filter(m=>m.threadId===summary.id)}))});
   return {...result,threads:shared.threads.map(({messages:_m,...t})=>t),
    messages:shared.threads.flatMap(t=>t.messages),
    avatarFormat:'shared-v1',avatars:shared.avatars};
  }
  await sleep(Math.min(1_500,Math.max(1,deadline-Date.now())));
 }
}
/** Best-effort mutation enrichment: the created message + authoritative
 * thread summary + fresh cursor, so the client merges instead of
 * re-downloading the inbox. Never fails the committed mutation. */
async function mutationDelta(accountId,threadId,messageId,{db,env,redis=null}){
 try{
  const state=await userSupportState(accountId,{db,env,redis});
  const thread=state.threads.find(t=>t.id===threadId);
  if(!thread)return {};
  const rows=await supportMessageRows(db,threadId);
  const row=rows.find(r=>r.id===messageId);
  return {thread:publicSummary(thread),
   ...(row?{message:{...messageRow(row,env),threadId}}:{}),
   cursor:encodeSupportCursor(state),unreadTotal:state.unreadTotal,
   suspension:state.suspension};
 }catch{return {};}
}

export async function listUserSupport(accountId,{db=database(),env=process.env,redis=null,sharedAvatars=false}={}){
  secret(env);
  await closeInactiveThreads(db);
  const threads=(await db.query(`SELECT t.id,t.subject,t.category,t.status,t.last_message_at,t.assigned_staff_id,
    a.display_name AS assigned_agent_name,a.role AS assigned_agent_role,a.avatar AS assigned_agent_avatar,
    last.id AS last_message_id
    FROM spdecode_shop.support_threads t
    LEFT JOIN spdecode_shop.staff_accounts a ON a.id=t.assigned_staff_id
    LEFT JOIN LATERAL (SELECT id FROM spdecode_shop.support_messages
      WHERE thread_id=t.id ORDER BY created_at DESC,id DESC LIMIT 1) last ON true
    WHERE t.account_id=$1 ORDER BY t.last_message_at DESC LIMIT 50`,[accountId])).rows;
  // Presencia real del agente asignado (best-effort: sin Redis = offline).
  const presence=await staffPresenceOnline(redis,threads.map(t=>t.assigned_staff_id));
  const reads=await readTimes(db,'user',accountId);
  const staffReads=new Map((await db.query(`SELECT r.thread_id,MAX(r.read_at) AS staff_read_at
    FROM spdecode_shop.support_thread_reads r
    JOIN spdecode_shop.support_threads t ON t.id=r.thread_id
    WHERE r.reader_kind='staff' AND t.account_id=$1
    GROUP BY r.thread_id`,[accountId])).rows.map(r=>[r.thread_id,new Date(r.staff_read_at).toISOString()]));
  const suspension=await activeSuspension(db,accountId);
  const messages=await Promise.all(threads.map(async thread=>{
    const rows=await supportMessageRows(db,thread.id);
    const rendered=rows.map(x=>messageRow(x,env));
    const since=reads.get(thread.id);
    const unread=rendered.filter(m=>m.sender==='admin'&&
      (since===undefined||new Date(m.at).getTime()>since)).length;
    // D7: the client marks the user's messages as "read" up to this point.
    const staffReadAt=staffReads.get(thread.id)??null;
    // Only public presentation fields, never staff ids or login details.
    const {assigned_staff_id:assignedStaffId,assigned_agent_name:name,
      assigned_agent_role:role,assigned_agent_avatar:avatar,
      last_message_id:lastMessageId,...rest}=thread;
    const agent=name?{name,role,avatar:avatar??null}:null;
    return {...rest,agent,agentOnline:presence.get(assignedStaffId)??false,unread,staffReadAt,
      lastMessageId:lastMessageId??null,messages:rendered};
  }));
  const inbox={threads:messages.map(publicSummary),
    unreadTotal:messages.reduce((n,t)=>n+t.unread,0),
    suspension:suspensionView(suspension),
    cursor:encodeSupportCursor({threads:messages,
      suspension:suspensionView(suspension)})};
  return sharedAvatars?shareSupportAvatars(inbox):inbox;
}

/** Lightweight unread counter: no message bodies, no decryption.
 * Poll this; fetch a thread differential only when lastMessageId moves. */
export async function supportSummary(accountId,{db=database(),env=process.env,redis=null}={}){
  secret(env);
  await closeInactiveThreads(db);
  const threads=(await db.query(`SELECT t.id,t.subject,t.category,t.status,t.last_message_at,t.assigned_staff_id,
      a.display_name AS assigned_agent_name,a.role AS assigned_agent_role,
      a.avatar AS assigned_agent_avatar,
      (SELECT MAX(r.read_at) FROM spdecode_shop.support_thread_reads r
        WHERE r.thread_id=t.id AND r.reader_kind='staff') AS staff_read_at,
      last.id AS last_message_id,
      (SELECT COUNT(*)::integer FROM spdecode_shop.support_messages m
        LEFT JOIN spdecode_shop.support_thread_reads r
          ON r.thread_id=t.id AND r.reader_kind='user' AND r.reader_id=$1
        WHERE m.thread_id=t.id AND m.sender_kind='admin'
          AND (r.read_at IS NULL OR m.created_at>r.read_at)) AS unread
    FROM spdecode_shop.support_threads t
    LEFT JOIN spdecode_shop.staff_accounts a ON a.id=t.assigned_staff_id
    LEFT JOIN LATERAL (SELECT id FROM spdecode_shop.support_messages
      WHERE thread_id=t.id ORDER BY created_at DESC,id DESC LIMIT 1) last ON true
    WHERE t.account_id=$1 ORDER BY t.last_message_at DESC LIMIT 50`,[accountId])).rows;
  const presence=await staffPresenceOnline(redis,threads.map(t=>t.assigned_staff_id));
  const suspension=await activeSuspension(db,accountId);
  const stateThreads=threads.map(row=>{
    const {assigned_staff_id:assignedStaffId,assigned_agent_name:name,
      assigned_agent_role:role,assigned_agent_avatar:avatar,
      last_message_id:lastMessageId,staff_read_at:staffReadAt,...rest}=row;
    return {...rest,agent:name?{name,role,avatar:avatar??null}:null,
      agentOnline:presence.get(assignedStaffId)??false,
      staffReadAt:staffReadAt?isoOf(staffReadAt):null,
      lastMessageId:lastMessageId??null};
  });
  const list=stateThreads.map(({subject,category,agent,staffReadAt,...t})=>t);
  return {summary:true,threads:list,
    unreadTotal:list.reduce((n,t)=>n+t.unread,0),
    suspension:suspensionView(suspension),
    cursor:encodeSupportCursor({threads:stateThreads,
      suspension:suspensionView(suspension)})};
}

/** Differential thread fetch: only messages after the client's cursor
 * (its last message id). Unknown/foreign cursor -> reset:true with the
 * full (<=150) thread so the client resyncs in one request. */
export async function listUserSupportSince(accountId,threadId,afterId,
    {db=database(),env=process.env,redis=null,sharedAvatars=false}={}){
  secret(env);
  if(!UUID.test(threadId)||!UUID.test(afterId))fail('INVALID_REQUEST');
  await closeInactiveThreads(db);
  const thread=(await db.query(`SELECT t.id,t.subject,t.category,t.status,t.last_message_at,t.assigned_staff_id,
      a.display_name AS assigned_agent_name,a.role AS assigned_agent_role,a.avatar AS assigned_agent_avatar
    FROM spdecode_shop.support_threads t
    LEFT JOIN spdecode_shop.staff_accounts a ON a.id=t.assigned_staff_id
    WHERE t.id=$1 AND t.account_id=$2`,[threadId,accountId])).rows[0];
  if(!thread)fail('SUPPORT_NOT_FOUND',404);
  const cursor=(await db.query(`SELECT id,created_at FROM spdecode_shop.support_messages
    WHERE id=$1 AND thread_id=$2`,[afterId,threadId])).rows[0];
  const rows=await supportMessageRows(db,threadId,
    cursor?{after:cursor,limit:151}:{limit:150});
  const hasMore=!!cursor&&rows.length>150;
  const rendered=rows.slice(0,150).map(x=>messageRow(x,env));
  const reads=await readTimes(db,'user',accountId);
  const since=reads.get(threadId);
  // Unread is counted in SQL over the whole thread, not just this page.
  const unread=(await db.query(`SELECT COUNT(*)::integer AS n
    FROM spdecode_shop.support_messages m
    WHERE m.thread_id=$1 AND m.sender_kind='admin'
      AND ($2::timestamptz IS NULL OR m.created_at>$2)`,
    [threadId,since===undefined?null:new Date(since).toISOString()])).rows[0]?.n??0;
  const summary=await supportSummary(accountId,{db,env,redis});
  const staffReadAt=(await db.query(`SELECT MAX(read_at) AS staff_read_at
    FROM spdecode_shop.support_thread_reads
    WHERE reader_kind='staff' AND thread_id=$1`,[threadId])).rows[0]?.staff_read_at;
  const presence=await staffPresenceOnline(redis,[thread.assigned_staff_id]);
  const {assigned_staff_id:assignedStaffId,assigned_agent_name:name,
    assigned_agent_role:role,assigned_agent_avatar:avatar,...rest}=thread;
  const agent=name?{name,role,avatar:avatar??null}:null;
  const result={differential:true,reset:!cursor,threadId,
    thread:{...rest,agent,agentOnline:presence.get(assignedStaffId)??false,
      unread,staffReadAt:staffReadAt?new Date(staffReadAt).toISOString():null},
    messages:rendered,
    nextCursor:rendered.length?rendered[rendered.length-1].id:afterId,
    hasMore,unread,unreadTotal:summary.unreadTotal,
    suspension:summary.suspension};
  if(!sharedAvatars)return result;
  const shared=shareSupportAvatars({threads:[{...result.thread,messages:result.messages}]});
  return {...result,avatarFormat:'shared-v1',avatars:shared.avatars};
}
export async function listAdminSupport({db=database(),env=process.env,principal=null,redis=null}={}){
  secret(env);
  await closeInactiveThreads(db);
  const limited=!!principal&&!principal.capabilities?.includes('support.assign');
  const threads=(await db.query(`SELECT t.id,t.subject,t.category,t.status,t.priority,
    t.assigned_staff_id,t.escalated_at,t.escalated_by,t.last_message_at,t.account_id,u.name,p.username,
    COALESCE(p.avatar_data,u.image) AS avatar,
    assigned.display_name AS assigned_name,assigned.username AS assigned_username
    FROM spdecode_shop.support_threads t
    JOIN shop_user u ON u.id=t.account_id
    LEFT JOIN spdecode_shop.profiles p ON p.account_id=t.account_id
    LEFT JOIN spdecode_shop.staff_accounts assigned ON assigned.id=t.assigned_staff_id
    WHERE ($1::boolean=false OR t.assigned_staff_id=$2::uuid OR t.assigned_staff_id IS NULL)
    ORDER BY t.last_message_at DESC LIMIT 100`,
    [limited,limited?principal.id:null])).rows;
  const agents=principal?.capabilities?.includes('support.assign')?(await db.query(`
    SELECT a.id,a.display_name AS name,a.username,a.role FROM spdecode_shop.staff_accounts a
    LEFT JOIN spdecode_shop.staff_custom_roles c ON c.code=a.role
    WHERE a.enabled=true AND a.must_change_password=false AND
      (a.role IN ('admin','support','moderator') OR
       (c.enabled=true AND c.permissions @> ARRAY['support.write']::text[]))
    ORDER BY a.display_name,a.id LIMIT 200`)).rows:[];
  const reads=principal?await readTimes(db,'staff',principal.id):new Map();
  // One query for every active suspension of the listed accounts (no N+1);
  // priorCount counts earlier suspensions of the same account, not the active one.
  const accountIds=[...new Set(threads.map(t=>t.account_id))];
  const suspensions=accountIds.length?(await db.query(`SELECT s.account_id,s.suspended_until,s.reason,
    (SELECT COUNT(*)::integer FROM spdecode_shop.support_suspensions s2
     WHERE s2.account_id=s.account_id AND s2.id<>s.id) AS prior_count
    FROM spdecode_shop.support_suspensions s
    WHERE s.lifted_at IS NULL AND s.suspended_until>now()
    AND s.account_id=ANY($1::text[])`,[accountIds])).rows:[];
  const suspensionByAccount=new Map(suspensions.map(s=>[s.account_id,
    {...suspensionView(s),priorCount:s.prior_count}]));
  // Presencia real de cada agente asignado (best-effort: sin Redis = offline).
  const presence=await staffPresenceOnline(redis,threads.map(t=>t.assigned_staff_id));
  const threadsWithMessages=await Promise.all(threads.map(async t=>{
    const rows=await supportMessageRows(db,t.id);
    const rendered=rows.map(row=>messageRow(row,env,'admin'));
    const since=reads.get(t.id);
    const unread=rendered.filter(m=>m.sender==='user'&&
      (since===undefined||new Date(m.at).getTime()>since)).length;
    return {...t,assignedOnline:presence.get(t.assigned_staff_id)??false,unread,suspension:suspensionByAccount.get(t.account_id)??null,messages:rendered};
  }));
  return {agents,threads:threadsWithMessages,
    unreadTotal:threadsWithMessages.reduce((n,t)=>n+t.unread,0)};
}
export async function replyAdminSupport(actor,input,{db=database(),env=process.env}={}){
  secret(env);
  const operator=typeof actor==='string'?{id:actor,name:'SP-DECODE',role:'admin'}:actor;
  const keys=Object.keys(input||{});
  if(!operator||typeof operator.id!=='string'||!operator.id||
     typeof operator.name!=='string'||operator.name.length<2||operator.name.length>80||
     !/^(owner|admin|support|moderator|x_[a-z][a-z0-9_]{1,12})$/.test(operator.role)||
     !UUID.test(input?.threadId)||
    keys.some(k=>!['threadId','action','message','subject','attachment'].includes(k))||
    !['reply','close','reopen','rename'].includes(input?.action)||
    (input.action==='rename'&&(typeof input.subject!=='string'||
      input.subject.trim().length<4||input.subject.trim().length>100))||
    (input.action!=='rename'&&keys.includes('subject'))||
    (input.action!=='reply'&&keys.includes('attachment')))fail('INVALID_REQUEST');
  const {text,image}=input.action==='reply'?messageContent(input):{text:null,image:null};
  // D3: the title is set by Yamada; rename changes only the subject, never
  // the status or last_message_at.
  const subject=input.action==='rename'?input.subject.trim():null;
  // Avatar snapshot: same rule as user profile avatars (data-URI JPEG ≤ 85 KB).
  // Undefined keeps the message without avatar; null clears it explicitly.
  const avatar=avatarInput(operator.avatar);
  const result=await transaction(async client=>{
    const thread=(await client.query('SELECT id,status,account_id,assigned_staff_id FROM spdecode_shop.support_threads WHERE id=$1 FOR UPDATE',
      [input.threadId])).rows[0];
    if(!thread)fail('SUPPORT_NOT_FOUND',404);
    if(!['owner','admin','moderator'].includes(operator.role)&&
       !operator.canAssign&&thread.assigned_staff_id!==operator.id)
      fail('SUPPORT_NOT_ASSIGNED',403);
    let accountNoticeId=null,replyAttachment=null,replyMessageId=null;
    if(input.action==='rename'){
      await client.query(`UPDATE spdecode_shop.support_threads SET subject=$2 WHERE id=$1`,
        [thread.id,subject]);
    }
    if(input.action==='reply'){
      if(thread.status==='closed')fail('SUPPORT_THREAD_CLOSED',409);
      const id=randomUUID();
      await client.query(`INSERT INTO spdecode_shop.support_messages
        (id,thread_id,sender_kind,ciphertext,agent_id,agent_name,agent_role,agent_avatar)
        VALUES($1,$2,'admin',$3,$4,$5,$6,$7)`,
        [id,thread.id,encryptOptionalText(thread.id,id,'admin',text,env),
         operator.id,operator.role==='owner'?'Ghost Developer':operator.name,operator.role,avatar??null]);
      replyAttachment=await insertAttachment(client,thread.id,id,image,env,'admin');
      replyMessageId=id;
      accountNoticeId=await recordAccountNotice(client,thread.account_id,
        'support:'+id,'support',thread.id);
    }
    const state=input.action==='rename'?thread.status:
      input.action==='reply'?'answered':input.action==='close'?'closed':'open';
    if(input.action!=='rename'){
      await client.query(`UPDATE spdecode_shop.support_threads SET status=$2,
        last_message_at=now() WHERE id=$1`,[thread.id,state]);
    }
    await client.query(`INSERT INTO spdecode_shop.audit(actor_id,action,resource_id)
      VALUES($1,$2,$3)`,[operator.id,'support_'+input.action,thread.id]);
    await client.query(`INSERT INTO spdecode_shop.staff_audit
      (id,actor_id,actor_role,action,target_id,details)
      VALUES($1,$2,$3,$4,$5,$6)`,[
      randomUUID(),operator.id,operator.role,'support_'+input.action,thread.id,
      JSON.stringify(input.action==='rename'?{status:state,subject}:{status:state})]);
    return {saved:true,status:state,accountId:thread.account_id,accountNoticeId,
      messageId:replyMessageId,attachment:replyAttachment};
  },db);
  if(result.accountNoticeId)
    await pushAccountNotice(result.accountId,result.accountNoticeId,'support',{db,env}).catch(()=>{});
  return {saved:result.saved,status:result.status,
    ...(result.messageId?{messageId:result.messageId}:{}),
    ...(result.attachment?{attachment:result.attachment}:{})};
}

export async function assignSupportThread(principal,input,{db=database()}={}){
  if(!(['owner','admin','moderator'].includes(principal?.role)||
      principal?.capabilities?.includes('support.assign'))||
     !UUID.test(input?.threadId)||
     Object.keys(input||{}).some(k=>!['threadId','action','assignedId','priority'].includes(k))||
     input.action!=='assign'||(input.assignedId!==null&&!UUID.test(input.assignedId))||
     (input.priority!==undefined&&!['low','normal','high'].includes(input.priority)))
    fail('INVALID_REQUEST',400);
  return transaction(async client=>{
    const thread=(await client.query('SELECT * FROM spdecode_shop.support_threads WHERE id=$1 FOR UPDATE',[input.threadId])).rows[0];
    if(!thread)fail('SUPPORT_NOT_FOUND',404);
    if(input.assignedId){
      const agent=(await client.query(`SELECT a.id FROM spdecode_shop.staff_accounts a
        LEFT JOIN spdecode_shop.staff_custom_roles c ON c.code=a.role
        WHERE a.id=$1 AND a.enabled=true AND a.must_change_password=false
          AND (a.role IN ('admin','support','moderator') OR
               (c.enabled=true AND c.permissions @> ARRAY['support.write']::text[]))`,
        [input.assignedId])).rows[0];
      if(!agent)fail('AGENT_NOT_AVAILABLE',409);
    }
    await client.query(`UPDATE spdecode_shop.support_threads
       SET assigned_staff_id=$2,priority=$3,updated_by=$4
       WHERE id=$1`,[thread.id,input.assignedId,input.priority??thread.priority,principal.id]);
    await client.query(`INSERT INTO spdecode_shop.staff_audit
     (id,actor_id,actor_role,action,target_id,details)
     VALUES($1,$2,$3,'support_assigned',$4,$5)`,[
       randomUUID(),principal.id,principal.role,thread.id,
       JSON.stringify({assignedStaffId:input.assignedId,priority:input.priority??thread.priority})]);
    return {saved:true,assignedId:input.assignedId,priority:input.priority??thread.priority};
  },db);
}

// Escalation to the owner (D5): when the assigned agent cannot solve the
// user's problem, the thread is marked escalated, raised to high priority,
// and the owner is notified through the admin notices feed. Who can escalate:
// anyone with support.assign (owner/admin/moderator) on any thread, or the
// assigned agent with support.write on their own thread. Idempotent:
// escalating an already escalated thread changes nothing and publishes no
// second notice or audit row.
export function escalationNoticeId(threadId){
  const chars=createHash('sha256').update('spdecode-support-escalation:'+threadId)
    .digest('hex').slice(0,32).split('');
  chars[12]='4';chars[16]='8';
  return [chars.slice(0,8).join(''),chars.slice(8,12).join(''),chars.slice(12,16).join(''),
    chars.slice(16,20).join(''),chars.slice(20,32).join('')].join('-');
}
// New-user-message notice: when a user writes in support, a durable
// notice is published so the owner sees it in the admin notices feed
// (panel Avisos / Admin app Notices) without opening the inbox. One
// entry per thread: the deterministic id keeps follow-up messages in
// the same thread from duplicating it. Staff replies never publish it.
// The notice carries no user text, only that an answer is needed.
export function newSupportMessageNoticeId(threadId){
  const chars=createHash('sha256').update('spdecode-support-new-message:'+threadId)
    .digest('hex').slice(0,32).split('');
  chars[12]='4';chars[16]='8';
  return [chars.slice(0,8).join(''),chars.slice(8,12).join(''),chars.slice(12,16).join(''),
    chars.slice(16,20).join(''),chars.slice(20,32).join('')].join('-');
}
async function publishNewSupportMessageNotice(threadId,{db=database(),env=process.env}={}){
 const id=await recordAdminNotice(db,{id:newSupportMessageNoticeId(threadId),
   recipientId:'owner',kind:'support_message',threadId});
 if(id)await pushAdminRecipientNotice('owner',id,{db,env});
}
async function publishEscalationNotice(threadId,{db=database(),env=process.env}={}){
 const id=await recordAdminNotice(db,{id:escalationNoticeId(threadId),
   recipientId:'owner',kind:'support_escalation',threadId});
 if(id)await pushAdminRecipientNotice('owner',id,{db,env});
}
export async function escalateSupportThread(principal,input,{db=database(),env=process.env}={}){
  const caps=Array.isArray(principal?.capabilities)?principal.capabilities:[];
  const canAssign=['owner','admin','moderator'].includes(principal?.role)||
    caps.includes('support.assign');
  const canWrite=caps.includes('support.write')&&!principal?.mustChangePassword;
  if(!principal||typeof principal.id!=='string'||!principal.id||
     !UUID.test(input?.threadId)||
     Object.keys(input||{}).some(k=>!['action','threadId'].includes(k))||
     input.action!=='escalate')fail('INVALID_REQUEST');
  if(!canAssign&&!canWrite)fail('FORBIDDEN',403);
  const result=await transaction(async client=>{
    const thread=(await client.query(`SELECT id,status,priority,assigned_staff_id,
      escalated_at,escalated_by FROM spdecode_shop.support_threads WHERE id=$1 FOR UPDATE`,
      [input.threadId])).rows[0];
    if(!thread)fail('SUPPORT_NOT_FOUND',404);
    if(!canAssign&&thread.assigned_staff_id!==principal.id)fail('SUPPORT_NOT_ASSIGNED',403);
    if(thread.escalated_at){
      return {saved:true,escalated:true,alreadyEscalated:true,thread:{
        id:thread.id,status:thread.status,priority:thread.priority,
        escalatedAt:new Date(thread.escalated_at).toISOString(),
        escalatedBy:thread.escalated_by,assignedStaffId:thread.assigned_staff_id}};
    }
    const updated=(await client.query(`UPDATE spdecode_shop.support_threads
      SET priority='high',escalated_at=now(),escalated_by=$2,updated_by=$2
      WHERE id=$1 RETURNING status,priority,escalated_at,escalated_by,assigned_staff_id`,
      [thread.id,principal.id])).rows[0];
    await client.query(`INSERT INTO spdecode_shop.staff_audit
      (id,actor_id,actor_role,action,target_id,details)
      VALUES($1,$2,$3,'support_escalated',$4,$5)`,[
      randomUUID(),principal.id,principal.role||'support',thread.id,
      JSON.stringify({priority:'high'})]);
    return {saved:true,escalated:true,alreadyEscalated:false,thread:{
      id:thread.id,status:updated.status,priority:updated.priority,
      escalatedAt:new Date(updated.escalated_at).toISOString(),
      escalatedBy:updated.escalated_by,assignedStaffId:updated.assigned_staff_id}};
  },db);
  // Best-effort owner notice: the durable feed is the channel the owner
  // reads in the panel and the Admin app (Notices). A missing or
  // misconfigured notice store must never fail the escalation itself, and
  // the deterministic id keeps a repeated escalation from duplicating it.
  if(!result.alreadyEscalated)
    await publishEscalationNotice(input.threadId,{db,env}).catch(()=>{});
  return result;
}

// Manual lift of an anti-spam suspension (D11 subnote: both Yamada and Ghost Developer).
// support.write covers the support role (Yamada) and the owner. A lifted
// suspension stays in the table with lifted_at set, so it still counts as a
// prior suspension for the panel.
const SUPPORT_WRITE_ROLES=new Set(['owner','admin','support','moderator']);
function canWriteSupport(principal){
  if(!principal||typeof principal.id!=='string'||!principal.id)return false;
  if(Array.isArray(principal.capabilities))
    return principal.capabilities.includes('support.write');
  return SUPPORT_WRITE_ROLES.has(principal.role);
}
export async function liftSupportSuspension(principal,accountId,{db=database()}={}){
  if(!canWriteSupport(principal)||typeof accountId!=='string'||!accountId||
     accountId.length>128)fail('INVALID_REQUEST');
  return transaction(async client=>{
    const row=(await client.query(`UPDATE spdecode_shop.support_suspensions
      SET lifted_at=now(),lifted_by=$2
      WHERE account_id=$1 AND lifted_at IS NULL AND suspended_until>now()
      RETURNING id`,[accountId,principal.id])).rows[0];
    if(!row)return {lifted:false};
    await client.query(`INSERT INTO spdecode_shop.staff_audit
      (id,actor_id,actor_role,action,target_id,details)
      VALUES($1,$2,$3,'support_suspension_lifted',$4,$5)`,[
      randomUUID(),principal.id,principal.role||'support',accountId,
      JSON.stringify({suspensionId:row.id})]);
    return {lifted:true};
  },db);
}
