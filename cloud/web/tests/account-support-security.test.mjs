import {test,before,after} from 'node:test';
import assert from 'node:assert/strict';
import {readFile,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID,generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import {deflateSync} from 'node:zlib';
import {PGlite} from '@electric-sql/pglite';
import {getMigrations} from 'better-auth/db/migration';
import {makeAuth} from '../lib/commerce/auth.mjs';
import {adminInbox} from '../lib/commerce/admin-notices.mjs';
import {readStoredFeed} from '../lib/notice-store.mjs';
import {createSupportThread,sendSupportMessage,listUserSupport,listAdminSupport,
 replyAdminSupport,markSupportThreadRead,encryptMessage,decryptMessage,
 liftSupportSuspension,escalateSupportThread,findAutoAssignStaffId,
 escalationNoticeId,newSupportMessageNoticeId,getSupportAttachment} from '../lib/commerce/support.mjs';
import {parseSupportAttachment,parseSupportImage,supportAttachmentResponse,
 SUPPORT_ATTACHMENT_MAX_BYTES} from '../lib/commerce/support-attachment.mjs';
import {touchStaffPresence,staffPresenceOnline,staffPresenceKey,
 STAFF_PRESENCE_TTL_SECONDS} from '../lib/commerce/staff-presence.mjs';
import {registerDevice,makeDeletionChallenge,authorizeDeviceDeletion,
 deleteAccountData} from '../lib/commerce/account-device.mjs';
let pg,db,auth;
const ids=[randomUUID(),randomUUID()];
const env={...process.env,NODE_ENV:'test',
 CLOUD_SITE_PUBLIC_ORIGIN:'http://localhost:3000',
 SPDECODE_ACCOUNTS_ENABLED:'true',SPDECODE_DATABASE_URL:'postgres://synthetic',
 BETTER_AUTH_SECRET:'support-qa-secret-'.repeat(3),
 GOOGLE_CLIENT_ID:'synthetic.apps.googleusercontent.com',GOOGLE_CLIENT_SECRET:'synthetic',
 SPDECODE_SUPPORT_ENCRYPTION_KEY:randomBytes(32).toString('hex')};
Object.assign(process.env,env);
before(async()=>{
 pg=new PGlite();
 const query=async(sql,params=[])=>{
  const r=await pg.query(sql,params);
  return {rows:r.rows,rowCount:r.rows.length||r.affectedRows||0};
 };
 db={query,connect:async()=>({query,release(){}})};
 auth=makeAuth(db,env);
 await (await getMigrations(auth.options)).runMigrations();
 for(const name of ['002_shop.sql','003_ads_free.sql','004_gifts.sql','005_account_support_apk.sql','006_support_agent_identity.sql','007_staff_permissions.sql','008_account_notifications.sql','009_staff_custom_roles.sql','010_support_reads_avatar.sql','011_support_autoassign_reads_antispam.sql','013_support_escalation.sql','016_private_admin_notices.sql','019_support_attachments.sql']){
  const sql=await readFile(new URL('../sql/'+name,import.meta.url),'utf8');
  await pg.exec(sql);
 }
 for(const [i,id] of ids.entries()){
  await db.query(`INSERT INTO shop_user(id,name,email,"emailVerified","createdAt","updatedAt")
   VALUES($1,$2,$3,true,now(),now())`,[id,'Support User '+i,id+'@example.invalid']);
 }
});
after(async()=>{await pg?.close();});
test('AES-256-GCM messages are bound to thread+sender and rejected on tampering',()=>{
 const thread=randomUUID(),id=randomUUID(),text='Private support inquiry with credentials omitted';
 const ciphertext=encryptMessage(thread,id,'user',text,{env});
 assert.equal(ciphertext.includes(text),false);
 const row={id,thread_id:thread,sender_kind:'user',ciphertext};
 assert.equal(decryptMessage(row,{env}),text);
 assert.throws(()=>decryptMessage({...row,sender_kind:'admin'},{env}),/SUPPORT_MESSAGE_UNAVAILABLE/);
 assert.throws(()=>decryptMessage({...row,ciphertext:ciphertext.slice(0,-4)+'AAAA'},{env}),/SUPPORT_MESSAGE_UNAVAILABLE/);
});
test('private inbox, reply, status and distinct-account ACL',async()=>{
 const thread=await createSupportThread(ids[0],{subject:'Decoder failure',
  category:'apk',message:'Unexpected result from recent APK'},{db,env});
 const messages=(await db.query('SELECT ciphertext FROM spdecode_shop.support_messages WHERE thread_id=$1',[thread.id])).rows;
 assert.equal(messages.length,1);
 assert.equal(messages[0].ciphertext.includes('Unexpected result'),false);
 const other=await listUserSupport(ids[1],{db,env});assert.equal(other.threads.length,0);
 await assert.rejects(sendSupportMessage(ids[1],thread.id,{message:'Intrusion'},{db,env}),/SUPPORT_NOT_FOUND/);
 await replyAdminSupport({id:'admin-test',name:'Operator QA',role:'admin'},
   {threadId:thread.id,action:'reply',message:'We will investigate.'},{db,env});
 await sendSupportMessage(ids[0],thread.id,{message:'Thank you'},{db,env});
 const owner=await listUserSupport(ids[0],{db,env});
 assert.deepEqual(owner.threads[0].messages.map(x=>x.sender),['user','admin','user']);
 assert.equal(owner.threads[0].messages[1].text,'We will investigate.');
 assert.equal(owner.threads[0].messages[1].agent.name,'Operator QA');
 assert.equal(owner.threads[0].messages[1].agent.role,'admin');
 const admin=await listAdminSupport({db,env});
 assert.equal(admin.threads[0].account_id,ids[0]);
 await replyAdminSupport('admin-test',{threadId:thread.id,action:'close'},{db,env});
 await assert.rejects(sendSupportMessage(ids[0],thread.id,{message:'More?'},{db,env}),/SUPPORT_THREAD_CLOSED/);
});
test('unread counters, mark-as-read and agent avatar snapshot',async()=>{
 const bytes=Buffer.alloc(100);bytes[0]=0xff;bytes[1]=0xd8;bytes[98]=0xff;bytes[99]=0xd9;
 const avatar='data:image/jpeg;base64,'+bytes.toString('base64');
 const thread=await createSupportThread(ids[0],{subject:'Unread check',
  category:'technical',message:'First message'},{db,env});
 const unreadOf=(listing,id)=>listing.threads.find(t=>t.id===id)?.unread;
 // Staff side: the new user message is unread; user side: nothing to read yet.
 let admin=await listAdminSupport({db,env});
 assert.equal(unreadOf(admin,thread.id),1);
 assert.equal(admin.unreadTotal,admin.threads.reduce((n,t)=>n+t.unread,0));
 let user=await listUserSupport(ids[0],{db,env});
 assert.equal(unreadOf(user,thread.id),0);
 // ACL on mark-as-read: another user sees nothing; unassigned staff is refused.
 await assert.rejects(markSupportThreadRead(thread.id,{kind:'user',id:ids[1]},{db}),/SUPPORT_NOT_FOUND/);
 await assert.rejects(markSupportThreadRead(thread.id,{kind:'staff',id:randomUUID()},{db}),/SUPPORT_NOT_ASSIGNED/);
 await assert.rejects(markSupportThreadRead(randomUUID(),{kind:'user',id:ids[0]},{db}),/SUPPORT_NOT_FOUND/);
 // Staff marks the thread read: only that thread clears, other threads keep theirs.
 // (The read state is per actor, so the listing must run as that staff member.)
 await markSupportThreadRead(thread.id,{kind:'staff',id:'f'.repeat(64),canSeeAll:true},{db});
 admin=await listAdminSupport({db,env,principal:{id:'f'.repeat(64),
   capabilities:['support.read','support.assign']}});
 assert.equal(unreadOf(admin,thread.id),0);
 // Admin reply with avatar: user sees 1 unread and the avatar snapshot on the message.
 await replyAdminSupport({id:'f'.repeat(64),name:'Operator QA',role:'owner',avatar},
   {threadId:thread.id,action:'reply',message:'Checking it.'},{db,env});
 user=await listUserSupport(ids[0],{db,env});
 assert.equal(unreadOf(user,thread.id),1);
 assert.equal(user.unreadTotal,user.threads.reduce((n,t)=>n+t.unread,0));
 assert.equal(user.threads.find(t=>t.id===thread.id).messages.at(-1).agent.avatar,avatar);
 assert.equal(user.threads.find(t=>t.id===thread.id).messages.at(-1).agent.name,'Ghost Developer');
 // User marks read: the thread clears; a reply without avatar emits null.
 await markSupportThreadRead(thread.id,{kind:'user',id:ids[0]},{db});
 user=await listUserSupport(ids[0],{db,env});
 assert.equal(unreadOf(user,thread.id),0);
 await replyAdminSupport({id:'f'.repeat(64),name:'Operator QA',role:'owner'},
   {threadId:thread.id,action:'reply',message:'No avatar here.'},{db,env});
 user=await listUserSupport(ids[0],{db,env});
 assert.equal(user.threads.find(t=>t.id===thread.id).messages.at(-1).agent.avatar,null);
 // Invalid avatars are rejected before any message is stored.
 await assert.rejects(replyAdminSupport({id:'f'.repeat(64),name:'Operator QA',role:'owner',avatar:'data:image/png;base64,AAAA'},
   {threadId:thread.id,action:'reply',message:'Bad avatar'},{db,env}),/INVALID_AVATAR/);
});
test('AndroidKeyStore-compatible P256 signatures require account binding and one-time challenge',async()=>{
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const keyId=randomUUID(),publicEncoded=publicKey.export({format:'der',type:'spki'}).toString('base64url');
 const signText=text=>sign('sha256',Buffer.from(text),privateKey).toString('base64url');
 const registration='SPDECODE-DEVICE-REGISTER-v1:'+ids[1]+':'+keyId;
 await registerDevice(ids[1],{keyId,publicKey:publicEncoded,signature:signText(registration)},{db});
 await assert.rejects(registerDevice(ids[0],{keyId,publicKey:publicEncoded,
  signature:signText(registration)},{db}),/DEVICE_SIGNATURE_INVALID/);
 const challenge=await makeDeletionChallenge(ids[1],keyId,{db});
 assert.match(challenge.challenge,/^SPDECODE-DELETE-v1:/);
 await assert.rejects(authorizeDeviceDeletion(ids[0],{...challenge,keyId,
   signature:signText(challenge.challenge)},{db}),/CHALLENGE_EXPIRED/);
 await authorizeDeviceDeletion(ids[1],{...challenge,keyId,
  signature:signText(challenge.challenge)},{db});
 await assert.rejects(authorizeDeviceDeletion(ids[1],{...challenge,keyId,
  signature:signText(challenge.challenge)},{db}),/CHALLENGE_EXPIRED/);
});
test('one open ticket, 4th ticket of the day suspends support for 1h, lift restores it',async()=>{
 const userId=randomUUID();
 await db.query(`INSERT INTO shop_user(id,name,email,"emailVerified","createdAt","updatedAt")
  VALUES($1,$2,$3,true,now(),now())`,[userId,'Spam QA',userId+'@example.invalid']);
 const mk=subject=>createSupportThread(userId,{subject,category:'technical',
  message:'Help with '+subject},{db,env});
 const t1=await mk('First issue');
 const t2=await mk('Second issue');
 // A new thread closes the previous open one: only one stays open (D4).
 let listing=await listUserSupport(userId,{db,env});
 assert.equal(listing.threads.find(t=>t.id===t1.id).status,'closed');
 assert.equal(listing.threads.find(t=>t.id===t2.id).status,'open');
 assert.equal(listing.suspension,null);
 await mk('Third issue');
 assert.equal((await listUserSupport(userId,{db,env})).suspension,null);
 // The 4th thread of the day is created AND suspends support for 1 hour.
 const t4=await mk('Fourth issue');
 assert.ok(t4.suspendedUntil);
 assert.ok(new Date(t4.suspendedUntil).getTime()>Date.now());
 assert.ok(new Date(t4.suspendedUntil).getTime()<=Date.now()+3600_000+5000);
 listing=await listUserSupport(userId,{db,env});
 assert.equal(listing.suspension?.reason,'too_many_tickets');
 assert.equal(listing.suspension?.suspendedUntil,t4.suspendedUntil);
 // Suspended: new threads and messages fail with 429 SUPPORT_SUSPENDED
 // carrying the suspension end.
 await assert.rejects(mk('Fifth issue'),e=>e.code==='SUPPORT_SUSPENDED'&&e.status===429&&
  typeof e.details?.suspendedUntil==='string');
 await assert.rejects(sendSupportMessage(userId,t4.id,{message:'Still there?'},{db,env}),
  e=>e.code==='SUPPORT_SUSPENDED'&&e.status===429);
 // The admin list shows the suspension on the thread, no priors yet.
 const admin=await listAdminSupport({db,env});
 const row=admin.threads.find(t=>t.id===t4.id);
 assert.equal(row.suspension?.reason,'too_many_tickets');
 assert.equal(row.suspension?.priorCount,0);
 // Lift by a support-role staff member restores access; a second lift is a no-op.
 const support={id:randomUUID(),role:'support',capabilities:['support.read','support.write']};
 assert.deepEqual(await liftSupportSuspension(support,userId,{db}),{lifted:true});
 assert.equal((await listUserSupport(userId,{db,env})).suspension,null);
 assert.deepEqual(await liftSupportSuspension(support,userId,{db}),{lifted:false});
 await sendSupportMessage(userId,t4.id,{message:'Back again'},{db,env});
 // Creating another thread the same day suspends again; the lifted one counts as prior.
 const t5=await mk('Fifth issue');
 assert.ok(t5.suspendedUntil);
 const admin2=await listAdminSupport({db,env});
 assert.equal(admin2.threads.find(t=>t.id===t5.id).suspension?.priorCount,1);
 // Without support.write the lift is refused.
 await assert.rejects(liftSupportSuspension({id:randomUUID(),role:'billing',
  capabilities:['users.read','billing.read']},userId,{db}),/INVALID_REQUEST/);
});
test('staff read receipt and inactivity close only when staff spoke last',async()=>{
 const userId=randomUUID();
 await db.query(`INSERT INTO shop_user(id,name,email,"emailVerified","createdAt","updatedAt")
  VALUES($1,$2,$3,true,now(),now())`,[userId,'Reads QA',userId+'@example.invalid']);
 const thread=await createSupportThread(userId,{subject:'Read receipt',
  category:'apk',message:'Hello'},{db,env});
 let listing=await listUserSupport(userId,{db,env});
 assert.equal(listing.threads[0].staffReadAt,null);
 await markSupportThreadRead(thread.id,{kind:'staff',id:randomUUID(),canSeeAll:true},{db});
 listing=await listUserSupport(userId,{db,env});
 assert.ok(listing.threads[0].staffReadAt);
 assert.ok(new Date(listing.threads[0].staffReadAt).getTime()<=Date.now());
 // Last message is from the user: 2h of silence does not close the thread.
 await db.query(`UPDATE spdecode_shop.support_threads SET last_message_at=now()-interval '2 hours' WHERE id=$1`,[thread.id]);
 listing=await listUserSupport(userId,{db,env});
 assert.equal(listing.threads[0].status,'open');
 // Staff replies and 2h pass with no user answer: the next list closes it.
 await replyAdminSupport({id:'f'.repeat(64),name:'Operator QA',role:'owner'},
  {threadId:thread.id,action:'reply',message:'Looking into it.'},{db,env});
 await db.query(`UPDATE spdecode_shop.support_threads SET last_message_at=now()-interval '2 hours' WHERE id=$1`,[thread.id]);
 listing=await listUserSupport(userId,{db,env});
 assert.equal(listing.threads[0].status,'closed');
});
test('confirmed deletion removes account and private messages',async()=>{
 await deleteAccountData(ids[1],{db});
 const user=await db.query('SELECT id FROM shop_user WHERE id=$1',[ids[1]]);
 assert.equal(user.rowCount,0);
 const inbox=await db.query('SELECT id FROM spdecode_shop.support_threads WHERE account_id=$1',[ids[1]]);
 assert.equal(inbox.rowCount,0);
});
let yamadaStaffId=null;
async function mkStaff(username,displayName){
 const id=randomUUID();
 await db.query(`INSERT INTO spdecode_shop.staff_accounts
  (id,username,display_name,role,password_hash,enabled,must_change_password)
  VALUES($1,$2,$3,'support',$4,true,false)`,[id,username,displayName,'0'.repeat(64)]);
 return id;
}
async function mkUser(){
 const id=randomUUID();
 await db.query(`INSERT INTO shop_user(id,name,email,"emailVerified","createdAt","updatedAt")
  VALUES($1,$2,$3,true,now(),now())`,[id,'Escalation QA',id+'@example.invalid']);
 return id;
}
test('auto-assignment finds Yamada case-insensitively',async()=>{
 yamadaStaffId=await mkStaff('yamada','Yamada');
 assert.equal(await findAutoAssignStaffId(db,env),yamadaStaffId);
 assert.equal(await findAutoAssignStaffId(db,{...env,
  SPDECODE_SUPPORT_AUTO_ASSIGN_NAME:'yamada'}),yamadaStaffId);
 assert.equal(await findAutoAssignStaffId(db,{...env,
  SPDECODE_SUPPORT_AUTO_ASSIGN_NAME:'YAMADA'}),yamadaStaffId);
 assert.equal(await findAutoAssignStaffId(db,{...env,
  SPDECODE_SUPPORT_AUTO_ASSIGN_NAME:'Ghost Developer'}),null);
 await db.query(`UPDATE spdecode_shop.staff_accounts SET enabled=false WHERE id=$1`,
  [yamadaStaffId]);
 assert.equal(await findAutoAssignStaffId(db,env),null);
 await db.query(`UPDATE spdecode_shop.staff_accounts SET enabled=true WHERE id=$1`,
  [yamadaStaffId]);
 assert.equal(await findAutoAssignStaffId(db,env),yamadaStaffId);
});
test('escalation notice id is a stable v4 UUID per thread',()=>{
 const id=randomUUID();
 assert.match(escalationNoticeId(id),
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
 assert.equal(escalationNoticeId(id),escalationNoticeId(id));
 assert.notEqual(escalationNoticeId(id),escalationNoticeId(randomUUID()));
});
test('escalation to Ghost Developer: assigned agent escalates, owner sees the mark, idempotent',async()=>{
 const otherId=await mkStaff('helper','Helper');
 const yamada={id:yamadaStaffId,role:'support',capabilities:['support.read','support.write']};
 const other={id:otherId,role:'support',capabilities:['support.read','support.write']};
 const owner={id:'o'.repeat(64),role:'owner',
  capabilities:['staff.read','staff.write','users.read','support.read','support.write',
   'support.assign','audit.read','billing.read']};
 const billing={id:randomUUID(),role:'billing',capabilities:['users.read','billing.read']};
 const userA=await mkUser(),userB=await mkUser();
 const thread=await createSupportThread(userA,{subject:'Escalation check',
  category:'technical',message:'Please help'},{db,env});
 assert.equal(thread.assignedStaffId,yamadaStaffId);
 // Another support agent who is not assigned cannot escalate.
 await assert.rejects(escalateSupportThread(other,{action:'escalate',threadId:thread.id},{db,env}),/SUPPORT_NOT_ASSIGNED/);
 // Staff without any support capability is refused outright.
 await assert.rejects(escalateSupportThread(billing,{action:'escalate',threadId:thread.id},{db,env}),/FORBIDDEN/);
 // Unknown thread.
 await assert.rejects(escalateSupportThread(yamada,{action:'escalate',threadId:randomUUID()},{db,env}),/SUPPORT_NOT_FOUND/);
 // Malformed input.
 await assert.rejects(escalateSupportThread(yamada,{action:'escalate',threadId:thread.id,extra:1},{db,env}),/INVALID_REQUEST/);
 // Yamada escalates his own thread: high priority + mark + one audit row.
 const first=await escalateSupportThread(yamada,{action:'escalate',threadId:thread.id},{db,env});
 assert.equal(first.saved,true);
 assert.equal(first.escalated,true);
 assert.equal(first.alreadyEscalated,false);
 assert.equal(first.thread.priority,'high');
 assert.equal(first.thread.escalatedBy,yamadaStaffId);
 assert.ok(Date.parse(first.thread.escalatedAt)<=Date.now());
 const audit=(await db.query(`SELECT action,actor_id FROM spdecode_shop.staff_audit
  WHERE target_id=$1 AND action='support_escalated'`,[thread.id])).rows;
 assert.equal(audit.length,1);
 assert.equal(audit[0].actor_id,yamadaStaffId);
 // The owner sees the escalated thread with its mark (canSeeAll).
 const listing=await listAdminSupport({db,env,principal:owner});
 const row=listing.threads.find(t=>t.id===thread.id);
 assert.equal(row.priority,'high');
 assert.ok(row.escalated_at);
 assert.equal(row.escalated_by,yamadaStaffId);
 // Idempotent: a second escalation changes nothing and adds no audit row.
 const second=await escalateSupportThread(yamada,{action:'escalate',threadId:thread.id},{db,env});
 assert.equal(second.alreadyEscalated,true);
 assert.equal(second.thread.priority,'high');
 const audit2=(await db.query(`SELECT id FROM spdecode_shop.staff_audit
  WHERE target_id=$1 AND action='support_escalated'`,[thread.id])).rows;
 assert.equal(audit2.length,1);
 // The owner can escalate a fresh thread even when it is not assigned to them.
 const threadB=await createSupportThread(userB,{subject:'Owner escalation',
  category:'payments',message:'Needs Ghost Developer'},{db,env});
 assert.equal(threadB.assignedStaffId,yamadaStaffId);
 const third=await escalateSupportThread(owner,{action:'escalate',threadId:threadB.id},{db,env});
 assert.equal(third.alreadyEscalated,false);
 assert.equal(third.thread.priority,'high');
 assert.equal(third.thread.escalatedBy,owner.id);
});
const noticeEnv={...env,CLOUD_NOTICE_STORE_PATH:'/app/notices/feed.json'};
test('new-user-message notice id is a stable v4 UUID per thread',()=>{
 const id=randomUUID();
 assert.match(newSupportMessageNoticeId(id),
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
 assert.equal(newSupportMessageNoticeId(id),newSupportMessageNoticeId(id));
 assert.notEqual(newSupportMessageNoticeId(id),newSupportMessageNoticeId(randomUUID()));
 assert.notEqual(newSupportMessageNoticeId(id),escalationNoticeId(id));
});
test('new user message publishes one notice per thread; staff reply adds none',async()=>{
 const root=await mkdtemp(join(tmpdir(),'support-notice-'));
 try{
  const user=await mkUser();
  const thread=await createSupportThread(user,{subject:'Notice check',
   category:'technical',message:'My VPN fails on login'},{db,env:noticeEnv,noticeRoot:root});
  assert.equal(await readStoredFeed({root,env:noticeEnv}),null);
  let feed=(await adminInbox('owner',{db,env:noticeEnv,root})).notices.filter(n=>n.id===newSupportMessageNoticeId(thread.id));
  assert.equal(feed.length,1);
  assert.equal(feed[0].id,newSupportMessageNoticeId(thread.id));
  assert.equal(feed[0].title,'Nuevo mensaje de soporte');
  assert.equal(feed[0].body,'Un usuario escribió en soporte y necesita respuesta.');
  assert.equal(feed[0].body.includes('My VPN fails'),false);
  assert.equal(feed[0].type,'general');
  assert.equal(feed[0].importance,'normal');
  assert.equal(feed[0].delivery,'poll');
  assert.equal(feed[0].expiresAt-feed[0].createdAt,24*3600000);
  // A user follow-up in the same thread does not duplicate the notice.
  await sendSupportMessage(user,thread.id,{message:'Still failing'},{db,env:noticeEnv,noticeRoot:root});
  feed=(await adminInbox('owner',{db,env:noticeEnv,root})).notices.filter(n=>n.id===newSupportMessageNoticeId(thread.id));
  assert.equal(feed.length,1);
  assert.equal(feed[0].id,newSupportMessageNoticeId(thread.id));
  // A staff reply publishes no new-message notice either.
  await replyAdminSupport({id:yamadaStaffId,name:'Yamada',role:'support'},
   {threadId:thread.id,action:'reply',message:'Checking it.'},{db,env});
  feed=(await adminInbox('owner',{db,env:noticeEnv,root})).notices.filter(n=>n.id===newSupportMessageNoticeId(thread.id));
  assert.equal(feed.length,1);
 }finally{await rm(root,{recursive:true,force:true});}
});
test('notice store failure never blocks a user message',async()=>{
 const root=await mkdtemp(join(tmpdir(),'support-notice-bad-'));
 try{
  const user=await mkUser();
  const badRoot=join(root,'missing');
  const failingDb={...db,query:(sql,args)=>{if(sql.includes('INSERT INTO spdecode_shop.admin_notices'))throw Error('ADMIN_NOTICE_STORE_DOWN');return db.query(sql,args);}};
  const thread=await createSupportThread(user,{subject:'Store down check',
   category:'technical',message:'Can you hear me?'},{db:failingDb,env:noticeEnv,noticeRoot:badRoot});
  let listing=await listUserSupport(user,{db,env});
  assert.equal(listing.threads[0].messages[0].text,'Can you hear me?');
  await sendSupportMessage(user,thread.id,{message:'Second attempt'},{db:failingDb,env:noticeEnv,noticeRoot:badRoot});
  listing=await listUserSupport(user,{db,env});
  assert.equal(listing.threads[0].messages.length,2);
  assert.equal(listing.threads[0].messages[1].text,'Second attempt');
 }finally{await rm(root,{recursive:true,force:true});}
});
// Redis falso con TTL para la presencia: expira como el real, pero el test
// puede caducar la clave a mano en vez de esperar 20 minutos.
class PresenceRedis{
 data=new Map();
 async set(k,v,o={}){this.data.set(k,{v,exp:o.EX?Date.now()+o.EX*1000:null});return 'OK';}
 async get(k){const e=this.data.get(k);if(!e)return null;
  if(e.exp&&e.exp<=Date.now()){this.data.delete(k);return null;}return e.v;}
 async exists(k){return (await this.get(k))===null?0:1;}
 async del(k){return this.data.delete(k);}
 expireKey(k){const e=this.data.get(k);if(e)e.exp=Date.now()-1;}
}
test('staff presence: touch marks online, TTL expiry clears it, flags reach both payloads',async()=>{
 const redis=new PresenceRedis();
 const staffId=await mkStaff('presence','Presence QA');
 const user=await mkUser();
 const thread=await createSupportThread(user,{subject:'Presence check',
  category:'technical',message:'Hello'},{db,env});
 await db.query('UPDATE spdecode_shop.support_threads SET assigned_staff_id=$1 WHERE id=$2',
  [staffId,thread.id]);
 const principal={id:staffId,capabilities:['support.read','support.write']};
 // Before any activity: offline on both sides, and the staff id is not leaked to the user.
 let admin=await listAdminSupport({db,env,redis,principal});
 assert.equal(admin.threads.find(t=>t.id===thread.id).assignedOnline,false);
 let listing=await listUserSupport(user,{db,env,redis});
 assert.equal(listing.threads.find(t=>t.id===thread.id).agentOnline,false);
 assert.equal(listing.threads[0].assigned_staff_id,undefined);
 // Unknown ids read offline; activity marks this agent online.
 assert.equal((await staffPresenceOnline(redis,[randomUUID()])).size,1);
 assert.equal([...(await staffPresenceOnline(redis,[randomUUID()])).values()][0],false);
 assert.equal(await touchStaffPresence(redis,staffId),true);
 assert.equal((await staffPresenceOnline(redis,[staffId])).get(staffId),true);
 admin=await listAdminSupport({db,env,redis,principal});
 assert.equal(admin.threads.find(t=>t.id===thread.id).assignedOnline,true);
 listing=await listUserSupport(user,{db,env,redis});
 assert.equal(listing.threads.find(t=>t.id===thread.id).agentOnline,true);
 // TTL expiry: the key is gone, the agent reads offline again on both sides.
 redis.expireKey(staffPresenceKey(staffId));
 assert.equal((await staffPresenceOnline(redis,[staffId])).get(staffId),false);
 admin=await listAdminSupport({db,env,redis,principal});
 assert.equal(admin.threads.find(t=>t.id===thread.id).assignedOnline,false);
 listing=await listUserSupport(user,{db,env,redis});
 assert.equal(listing.threads.find(t=>t.id===thread.id).agentOnline,false);
 // TTL is 20 minutes (15 min review + 5 min margin).
 assert.equal(STAFF_PRESENCE_TTL_SECONDS,20*60);
});
test('staff presence: a Redis failure never breaks the inbox (offline)',async()=>{
 const failing={async set(){throw Error('redis down');},
  async exists(){throw Error('redis down');}};
 assert.equal(await touchStaffPresence(failing,randomUUID()),false);
 const user=await mkUser();
 const thread=await createSupportThread(user,{subject:'Redis down check',
  category:'technical',message:'Hello'},{db,env});
 const listing=await listUserSupport(user,{db,env,redis:failing});
 assert.equal(listing.threads.find(t=>t.id===thread.id).agentOnline,false);
 const admin=await listAdminSupport({db,env,redis:failing});
 assert.equal(admin.threads.find(t=>t.id===thread.id).assignedOnline,false);
});

// --- Support screenshot attachments (019) ---
const CRC_TABLE=(()=>{const t=new Int32Array(256);
 for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xedb88320^(c>>>1):c>>>1;t[n]=c;}
 return t;})();
function pngChunk(type,data){
 const len=Buffer.alloc(4);len.writeUInt32BE(data.length);
 const body=Buffer.concat([Buffer.from(type,'ascii'),data]);
 let c=0xffffffff;for(const b of body)c=CRC_TABLE[(c^b)&0xff]^(c>>>8);
 const crc=Buffer.alloc(4);crc.writeUInt32BE((c^0xffffffff)>>>0);
 return Buffer.concat([len,body,crc]);
}
function makePng({width=2,height=3,extraChunks=[]}={}){
 const ihdr=Buffer.alloc(13);
 ihdr.writeUInt32BE(width,0);ihdr.writeUInt32BE(height,4);
 ihdr[8]=8;ihdr[9]=6;
 const raw=Buffer.concat(Array.from({length:height},
  ()=>Buffer.concat([Buffer.from([0]),Buffer.alloc(width*4,0x7f)])));
 return Buffer.concat([Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]),
  pngChunk('IHDR',ihdr),...extraChunks,
  pngChunk('IDAT',deflateSync(raw)),pngChunk('IEND',Buffer.alloc(0))]);
}
const JPEG_1X1=Buffer.from('/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AvwH/2Q==','base64');
const WEBP_1X1=Buffer.from('UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA','base64');
const attachmentOf=(buf,mimeType)=>({mimeType,dataBase64:buf.toString('base64')});

test('attachment parser: still JPEG/PNG/WebP, metadata stripped, aliases',()=>{
 const png=makePng({extraChunks:[pngChunk('tEXt',Buffer.from('Comment\0secret-location'))]});
 const parsed=parseSupportAttachment(attachmentOf(png,'image/png'));
 assert.equal(parsed.mimeType,'image/png');
 assert.deepEqual([parsed.width,parsed.height],[2,3]);
 assert.equal(parsed.bytes.includes('secret-location'),false);
 assert.equal(parsed.byteSize,parsed.bytes.length);
 // Legacy `data` alias works; both fields together are ambiguous.
 assert.equal(parseSupportAttachment({mimeType:'image/png',
  data:png.toString('base64')}).width,2);
 assert.throws(()=>parseSupportAttachment({mimeType:'image/png',
  data:png.toString('base64'),dataBase64:png.toString('base64')}),/INVALID_ATTACHMENT/);
 // JPEG EXIF APP1 segment is dropped before storage.
 const exif=Buffer.from('Exif\0\0secret-gps','latin1');
 const app1=Buffer.concat([Buffer.from([0xff,0xe1,
  (exif.length+2)>>8,(exif.length+2)&0xff]),exif]);
 const jpeg=Buffer.concat([JPEG_1X1.subarray(0,2),app1,JPEG_1X1.subarray(2)]);
 const parsedJpeg=parseSupportAttachment(attachmentOf(jpeg,'image/jpeg'));
 assert.deepEqual([parsedJpeg.width,parsedJpeg.height],[1,1]);
 assert.equal(parsedJpeg.bytes.includes('secret-gps'),false);
 const parsedWebp=parseSupportAttachment(attachmentOf(WEBP_1X1,'image/webp'));
 assert.deepEqual([parsedWebp.mimeType,parsedWebp.width,parsedWebp.height],
  ['image/webp',1,1]);
});
test('attachment parser rejects GIF/SVG/animated/mismatch/oversize/bombs',()=>{
 const png=makePng();
 const bad=[
  ()=>parseSupportImage(Buffer.from('GIF89a\x01\x00\x01\x00\x00\x00\x00;','latin1')),
  ()=>parseSupportImage(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>')),
  ()=>parseSupportAttachment(attachmentOf(png,'image/jpeg')),
  ()=>parseSupportAttachment({mimeType:'image/png',
    dataBase64:'data:image/png;base64,'+png.toString('base64')}),
  ()=>parseSupportAttachment({mimeType:'image/png',dataBase64:'!!!!'}),
  ()=>parseSupportAttachment(attachmentOf(
    Buffer.alloc(SUPPORT_ATTACHMENT_MAX_BYTES+1),'image/png')),
  ()=>{const ihdr=Buffer.alloc(13);ihdr.writeUInt32BE(8192,0);
    ihdr.writeUInt32BE(8192,4);ihdr[8]=8;ihdr[9]=6;
    return parseSupportImage(Buffer.concat([
     Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]),
     pngChunk('IHDR',ihdr),pngChunk('IEND',Buffer.alloc(0))]));},
  ()=>parseSupportImage(makePng({extraChunks:[
    pngChunk('acTL',Buffer.from([0,0,0,2,0,0,0,0]))]})),
  ()=>parseSupportImage(png.subarray(0,png.length-5)),
  ()=>parseSupportImage(Buffer.concat([png,Buffer.from('<script>')])),
 ];
 for(const fn of bad)assert.throws(fn,/INVALID_ATTACHMENT/);
 // Animated WebP: VP8X animation flag in front of the still VP8 chunk.
 const vp8x=Buffer.alloc(18);vp8x.write('VP8X','ascii');vp8x.writeUInt32LE(10,4);
 vp8x[8]=0x02;
 const animated=Buffer.concat([Buffer.from('RIFF\0\0\0\0WEBP','latin1'),
  vp8x,WEBP_1X1.subarray(12)]);
 animated.writeUInt32LE(animated.length-8,4);
 assert.throws(()=>parseSupportImage(animated),/INVALID_ATTACHMENT/);
});
test('attachment download response is inline, sandboxed and never cached',async()=>{
 const id=randomUUID();
 const response=supportAttachmentResponse({id,mimeType:'image/png',
  bytes:makePng()});
 assert.equal(response.headers.get('content-type'),'image/png');
 assert.equal(response.headers.get('x-content-type-options'),'nosniff');
 assert.match(response.headers.get('cache-control'),/no-store/);
 assert.match(response.headers.get('content-security-policy'),/sandbox/);
 assert.equal(response.headers.get('content-disposition'),
  'inline; filename="support-'+id+'.png"');
 assert.ok((await response.arrayBuffer()).byteLength>0);
});
test('image messages: optional text, encrypted storage, owner+all-support ACL',async()=>{
 const user=await mkUser(),other=await mkUser();
 const png=makePng({extraChunks:[pngChunk('tEXt',Buffer.from('Comment\0secret-location'))]});
 const expected=parseSupportAttachment(attachmentOf(png,'image/png'));
 // Image-only first message: no text required with an attachment.
 const thread=await createSupportThread(user,{subject:'Screenshot issue',
  category:'technical',attachment:attachmentOf(png,'image/png')},{db,env});
 assert.equal(thread.attachment.mimeType,'image/png');
 assert.equal(thread.attachment.url,'/api/support?attachment='+thread.attachment.id);
 let listing=await listUserSupport(user,{db,env});
 let first=listing.threads.find(t=>t.id===thread.id).messages[0];
 assert.equal(first.text,'');
 assert.deepEqual(first.attachment,thread.attachment);
 assert.equal(JSON.stringify(listing).includes('secret-location'),false);
 assert.equal(JSON.stringify(listing).includes('dataBase64'),false);
 // Stored bytes are ciphertext, never the (stripped) plaintext image.
 const stored=(await db.query(`SELECT * FROM spdecode_shop.support_attachments
  WHERE id=$1`,[thread.attachment.id])).rows[0];
 assert.equal(stored.byte_size,expected.byteSize);
 assert.equal(Buffer.from(stored.ciphertext).includes('secret-location'),false);
 assert.equal(Buffer.from(stored.ciphertext).equals(expected.bytes),false);
 // Owner downloads the stripped image; another account gets a plain 404.
 const own=await getSupportAttachment(thread.attachment.id,
  {kind:'user',id:user},{db,env});
 assert.ok(own.bytes.equals(expected.bytes));
 await assert.rejects(getSupportAttachment(thread.attachment.id,
  {kind:'user',id:other},{db,env}),/SUPPORT_NOT_FOUND/);
 await assert.rejects(getSupportAttachment(randomUUID(),
  {kind:'user',id:user},{db,env}),/SUPPORT_NOT_FOUND/);
 // Any support.read staff may view it, even unassigned and even though the
 // limited admin listing does not show them this thread.
 const helperId=randomUUID();
 await db.query(`UPDATE spdecode_shop.support_threads SET assigned_staff_id=$1
  WHERE id=$2`,[yamadaStaffId||randomUUID(),thread.id]);
 const adminListing=await listAdminSupport({db,env,
  principal:{id:helperId,capabilities:['support.read']}});
 assert.equal(adminListing.threads.some(t=>t.id===thread.id),false);
 const staffView=await getSupportAttachment(thread.attachment.id,
  {kind:'staff',id:helperId,canRead:true},{db,env});
 assert.ok(staffView.bytes.equals(expected.bytes));
 await assert.rejects(getSupportAttachment(thread.attachment.id,
  {kind:'staff',id:helperId,canRead:false},{db,env}),/FORBIDDEN/);
 // Admin listing carries the admin download URL, still without bytes.
 const ownerListing=await listAdminSupport({db,env});
 const adminFirst=ownerListing.threads.find(t=>t.id===thread.id).messages[0];
 assert.equal(adminFirst.attachment.url,
  '/api/admin/support?attachment='+thread.attachment.id);
 // Image + text from the user, image-only reply from staff.
 const sent=await sendSupportMessage(user,thread.id,{message:'Here it is',
  attachment:attachmentOf(JPEG_1X1,'image/jpeg')},{db,env});
 assert.equal(sent.attachment.mimeType,'image/jpeg');
 const reply=await replyAdminSupport({id:'f'.repeat(64),name:'Operator QA',role:'owner'},
  {threadId:thread.id,action:'reply',
   attachment:attachmentOf(WEBP_1X1,'image/webp')},{db,env});
 assert.equal(reply.attachment.url,'/api/admin/support?attachment='+reply.attachment.id);
 listing=await listUserSupport(user,{db,env});
 const messages=listing.threads.find(t=>t.id===thread.id).messages;
 assert.deepEqual(messages.map(m=>m.sender),['user','user','admin']);
 assert.equal(messages[1].text,'Here it is');
 assert.equal(messages[2].text,'');
 assert.equal(messages[2].attachment.url,'/api/support?attachment='+reply.attachment.id);
 const staffImage=await getSupportAttachment(reply.attachment.id,
  {kind:'user',id:user},{db,env});
 assert.ok(staffImage.bytes.equals(WEBP_1X1));
 // Text is still required when there is no attachment (old clients).
 await assert.rejects(sendSupportMessage(user,thread.id,{},{db,env}),
  /INVALID_MESSAGE/);
 await assert.rejects(sendSupportMessage(user,thread.id,{message:'  '},{db,env}),
  /INVALID_MESSAGE/);
 // An invalid image stores nothing; attachments ride replies only.
 const before=(await db.query(`SELECT COUNT(*)::integer AS n
  FROM spdecode_shop.support_messages WHERE thread_id=$1`,[thread.id])).rows[0].n;
 await assert.rejects(sendSupportMessage(user,thread.id,
  {attachment:{mimeType:'image/png',dataBase64:Buffer.from('not an image at all').toString('base64')}},
  {db,env}),/INVALID_ATTACHMENT/);
 await assert.rejects(replyAdminSupport({id:'f'.repeat(64),name:'Operator QA',role:'owner'},
  {threadId:thread.id,action:'close',
   attachment:attachmentOf(png,'image/png')},{db,env}),/INVALID_REQUEST/);
 const afterCount=(await db.query(`SELECT COUNT(*)::integer AS n
  FROM spdecode_shop.support_messages WHERE thread_id=$1`,[thread.id])).rows[0].n;
 assert.equal(afterCount,before);
 // Tampered ciphertext fails closed instead of serving altered bytes.
 const tampered=Buffer.from(stored.ciphertext);tampered[0]^=0xff;
 await db.query(`UPDATE spdecode_shop.support_attachments SET ciphertext=$1
  WHERE id=$2`,[tampered,thread.attachment.id]);
 await assert.rejects(getSupportAttachment(thread.attachment.id,
  {kind:'user',id:user},{db,env}),/SUPPORT_ATTACHMENT_UNAVAILABLE/);
});
test('inbox still lists when migration 019 has not been applied yet',async()=>{
 // Production incident 2026-12-15: `spdecode update all` deployed code
 // whose listing LEFT JOINs support_attachments, but the updater never
 // runs commerce migrations, so the table did not exist and both inboxes
 // failed with 42P01. Listing must degrade to text-only, never break.
 const user=await mkUser();
 const thread=await createSupportThread(user,{subject:'No attachments table',
  category:'technical',message:'Text only please'},{db,env});
 await db.query('DROP TABLE spdecode_shop.support_attachments');
 try{
  const admin=await listAdminSupport({db,env});
  const adminThread=admin.threads.find(t=>t.id===thread.id);
  assert.ok(adminThread);
  assert.equal(adminThread.messages[0].text,'Text only please');
  assert.equal(adminThread.messages[0].attachment,undefined);
  const listing=await listUserSupport(user,{db,env});
  const userThread=listing.threads.find(t=>t.id===thread.id);
  assert.ok(userThread);
  assert.equal(userThread.messages[0].text,'Text only please');
  assert.equal(userThread.messages[0].attachment,undefined);
  await assert.rejects(getSupportAttachment(randomUUID(),
   {kind:'user',id:user},{db,env}),/SUPPORT_NOT_FOUND/);
 }finally{
  const sql=await readFile(new URL('../sql/019_support_attachments.sql',
   import.meta.url),'utf8');
  await pg.exec(sql);
 }
});
