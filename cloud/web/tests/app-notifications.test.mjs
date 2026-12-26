import test from 'node:test';
import assert from 'node:assert/strict';
import {scryptSync,randomBytes,randomUUID,createHmac} from 'node:crypto';
import {adminNotices,notificationFeedRequest,validNotice} from '../lib/app-notifications.mjs';
import {bindVerifiedRequest} from '../lib/v2-bound-request.mjs';
import {loginRequest} from '../lib/c6-admin-api.mjs';
import {pushNotice} from '../lib/notice-push.mjs';
const salt=randomBytes(16),password='notification test password 123456';
Object.assign(process.env,{CLOUD_ADMIN_ENABLED:'true',CLOUD_TRUST_PROXY:'true',CLOUD_ADMIN_USERNAME:'admin',
 CLOUD_ADMIN_PASSWORD_SCRYPT:'scrypt$16384$8$1$'+salt.toString('hex')+'$'+scryptSync(password,salt,64).toString('hex'),
 CLOUD_ADMIN_SESSION_KEY:'a'.repeat(64),CLOUD_ADMIN_PUBLIC_ORIGIN:'https://panel.example.test',CLOUD_REDIS_URL:'redis://redis:6379'});
class Redis {
 data=new Map();counts=new Map();
 async get(k){return this.data.get(k)??null;}
 async set(k,v,o={}){if(o.NX&&this.data.has(k))return null;this.data.set(k,v);return 'OK';}
 async del(k){return this.data.delete(k);}
 async incr(k){const n=(this.counts.get(k)||0)+1;this.counts.set(k,n);return n;}
 async expire(){return 1;}
 async eval(script,o){if(script.includes('spdecode:throttle:v1'))return this.incr(o.keys[0]);
  if(await this.get(o.keys[0])===o.arguments[0])return this.del(o.keys[0]);return 0;}
}
const req=(body,cookie='',action=true)=>new Request('https://panel.example.test/api/admin/notifications',{method:'POST',
 headers:{'Content-Type':'application/json',Origin:'https://panel.example.test',Cookie:cookie,...(action?{'X-SPDecode-Admin-Action':'1'}:{})},body:JSON.stringify(body)});
const getReq=(cookie='')=>new Request('https://panel.example.test/api/admin/notifications',{method:'GET',
 headers:{Cookie:cookie}});
test('staff with support.read can read the feed; staff without it cannot; publishing stays owner-only',async()=>{
 const redis=new Redis(),options={storeProvider:async()=>redis,push:async()=>{throw Error('offline');}};
 const login=await loginRequest(req({username:'admin',password}),{...options,turnstileVerifier:async()=>({ok:true})});
 assert.equal(login.status,200);const cookie=login.headers.get('set-cookie').split(';')[0];
 const input={id:randomUUID(),title:'Aviso para soporte',body:'Hay un mensaje nuevo'};
 assert.equal((await adminNotices(req(input,cookie),options)).status,201);
 const mkStaff=async role=>{
  const id=randomUUID(),jti=randomUUID(),now=Math.floor(Date.now()/1000);
  const claim={aud:'spdecode-staff-v1',sub:id,jti,iat:now,exp:now+90*24*3600,version:1};
  const body=Buffer.from(JSON.stringify(claim)).toString('base64url');
  const token=body+'.'+createHmac('sha256','a'.repeat(64)).update(body).digest('base64url');
  await redis.set('spdecode:staff:session:'+jti,id+':1');
  const row={id,username:role+'-qa',display_name:role+' QA',role,enabled:true,
   must_change_password:false,session_version:1,last_login_at:null,
   created_at:new Date(),updated_at:new Date(),avatar:null};
  const db={query:async sql=>{
   if(String(sql).includes('FROM spdecode_shop.staff_accounts WHERE id='))return {rows:[row]};
   return {rows:[]};
  }};
  return {cookie:'spdecode_staff_session='+token,db};
 };
 const support=await mkStaff('support');
 const staffOptions={...options,panelOptions:{db:support.db}};
 const read=await adminNotices(getReq(support.cookie),staffOptions);
 assert.equal(read.status,200);
 const feed=await read.json();
 assert.equal(feed.notices.length,1);
 assert.equal(feed.notices[0].title,'Aviso para soporte');
 // The owner reads the same feed, unchanged.
 const ownerRead=await adminNotices(getReq(cookie),options);
 assert.equal(ownerRead.status,200);
 assert.equal((await ownerRead.json()).notices.length,1);
 // No session at all: 401.
 assert.equal((await adminNotices(getReq(),options)).status,401);
 // Staff without support.read: 403.
 const billing=await mkStaff('billing');
 assert.equal((await adminNotices(getReq(billing.cookie),
  {...options,panelOptions:{db:billing.db}})).status,403);
 // Publishing as staff stays owner-only: no admin cookie, so 401.
 assert.equal((await adminNotices(req({id:randomUUID(),title:'X',body:'Y'},support.cookie),
  staffOptions)).status,401);
});
test('publication requires admin and CSRF; replay cannot duplicate; expired notices omitted',async()=>{
 const redis=new Redis(),options={storeProvider:async()=>redis,push:async()=>{throw Error('offline');}};
 const input={id:randomUUID(),title:'Servicio',body:'Aviso de prueba'};
 assert.equal((await adminNotices(req(input),options)).status,401);
 const login=await loginRequest(req({username:'admin',password}),{...options,turnstileVerifier:async()=>({ok:true})});
 assert.equal(login.status,200);const cookie=login.headers.get('set-cookie').split(';')[0];
 assert.equal((await adminNotices(req(input,cookie,false),options)).status,403);
 for(const bad of [{...input,url:'https://evil.test'}, {...input,title:'a'.repeat(81)}, {...input,id:'../../x'}])
  assert.equal((await adminNotices(req(bad,cookie),options)).status,400);
 const published=await adminNotices(req(input,cookie),options);assert.equal(published.status,201);
 assert.equal((await published.json()).delivery,'periodic-push-failed');
 assert.equal((await (await adminNotices(req(input,cookie),options)).json()).status,'already-published');
 const feed=()=>new Request('https://example.test/internal',{method:'POST',body:'{}'});
 assert.equal((await notificationFeedRequest(feed(),options)).status,401);
 const request=feed();bindVerifiedRequest(request,{key:'verified-server-context'});
 const body=await (await notificationFeedRequest(request,options)).json();assert.equal(body.notices.length,1);
 assert.equal(body.notices[0].body,input.body);
 assert(!validNotice({...body.notices[0],expiresAt:Date.now()-1}));
 assert(!validNotice({...body.notices[0],body:'\u202eunsafe'}));
});
test('without Firebase credentials no external request is attempted',async()=>{
 assert.equal(await pushNotice(randomUUID(),{env:{},fetchImpl:()=>{throw Error('unexpected network')}}),'periodic');
});
test('FCM public announcement displays the real panel title and body',async()=>{
 const {generateKeyPairSync,verify}=await import('node:crypto');
 const pair=generateKeyPairSync('rsa',{modulusLength:2048}),id=randomUUID();
 const account={type:'service_account',project_id:'notice-project',client_email:'notices@notice-project.iam.gserviceaccount.com',
  private_key:pair.privateKey.export({format:'pem',type:'pkcs8'})};
 const calls=[];
 const result=await pushNotice(id,{title:'Catálogo CAT 175',body:'Nuevas apps integradas',
  env:{CLOUD_NOTICE_FCM_SERVICE_ACCOUNT_JSON:JSON.stringify(account)},fetchImpl:async(url,opts)=>{
  calls.push(url);assert.equal(opts.redirect,'error');
  if(calls.length===1) {
   assert.equal(url,'https://oauth2.googleapis.com/token');
   const jwt=new URLSearchParams(opts.body).get('assertion'),parts=jwt.split('.');
   assert(verify('RSA-SHA256',Buffer.from(parts.slice(0,2).join('.')),pair.publicKey,Buffer.from(parts[2],'base64url')));
   const claims=JSON.parse(Buffer.from(parts[1],'base64url'));
   assert.equal(claims.scope,'https://www.googleapis.com/auth/firebase.messaging');
   assert.equal(claims.exp-claims.iat,300);
   return Response.json({token_type:'Bearer',access_token:'synthetic-oauth'});
  }
  assert.equal(url,'https://fcm.googleapis.com/v1/projects/notice-project/messages:send');
  assert.equal(opts.headers.Authorization,'Bearer synthetic-oauth');
  const data=JSON.parse(opts.body);assert.deepEqual(data.message.data,{noticeId:id});
  assert.equal(data.message.topic,'spdecode-notices-v1');assert.equal(data.message.android.priority,'normal');
  assert.deepEqual(data.message.notification,{title:'Catálogo CAT 175',body:'Nuevas apps integradas'});
   assert.equal(data.message.android.notification.channel_id,'service-notices-chime-v2');
  return Response.json({name:'synthetic-message'});
 }});
 assert.equal(result,'push');assert.equal(calls.length,2);
});
test('FCM diagnostic uses validate_only and never transmits notice text',async()=>{
 const {generateKeyPairSync}=await import('node:crypto');const pair=generateKeyPairSync('rsa',{modulusLength:2048});
 const account={type:'service_account',project_id:'sp-decode-android',client_email:'notices@sp-decode-android.iam.gserviceaccount.com',private_key:pair.privateKey.export({format:'pem',type:'pkcs8'})};
 const id=randomUUID();let calls=0;
 assert.equal(await pushNotice(id,{env:{CLOUD_NOTICE_FCM_SERVICE_ACCOUNT_JSON:JSON.stringify(account),CLOUD_NOTICE_FCM_PROJECT_ID:'sp-decode-android'},validateOnly:true,fetchImpl:async(url,options)=>{
  if(++calls===1)return Response.json({token_type:'Bearer',access_token:'synthetic-token'});
  assert.equal(url,'https://fcm.googleapis.com/v1/projects/sp-decode-android/messages:send');
  const body=JSON.parse(options.body);assert.equal(body.validate_only,true);assert.deepEqual(body.message.data,{noticeId:id});
  assert.equal(body.message.notification.title,'SP-DECODE');return Response.json({});
 }}),'push');assert.equal(calls,2);
});

test('new notifications are typed, have bounded expiry, and periodic-only avoids FCM',async()=>{
 const redis=new Redis(),pushed=[];
 const options={storeProvider:async()=>redis,push:async(id,opts)=>{pushed.push({id,opts});return 'push';}};
 const login=await loginRequest(req({username:'admin',password}),{...options,turnstileVerifier:async()=>({ok:true})});
 assert.equal(login.status,200);const cookie=login.headers.get('set-cookie').split(';')[0];
 const input={id:randomUUID(),title:'Catálogo actualizado',body:'Consulta los cambios',
   type:'catalog',importance:'normal',delivery:'poll',ttlHours:6};
 for(const invalid of [
  {...input,type:'unknown'},
  {...input,importance:'admin'},
  {...input,delivery:'topic:all'},
  {...input,ttlHours:999},
  {...input,url:'https://invalid.example'}
 ])assert.equal((await adminNotices(req(invalid,cookie),options)).status,400);
 const before=Date.now();
 const response=await adminNotices(req(input,cookie),options);
 assert.equal(response.status,201);
 const result=await response.json();
 assert.equal(result.delivery,'periodic');assert.equal(pushed.length,0);
 const read=new Request('https://example.test/notifications',{method:'POST',body:'{}'});
 bindVerifiedRequest(read,{key:'eligible-session'});
 const feed=await (await notificationFeedRequest(read,options)).json();
 assert(Number.isSafeInteger(feed.serverTime)&&feed.serverTime>=before);
 assert.equal(feed.notices.length,1);
 const saved=feed.notices[0];
 assert.equal(saved.type,'catalog');
 assert.equal(saved.importance,'normal');
 assert.equal(saved.delivery,'poll');
 assert.equal(saved.expiresAt-saved.createdAt,6*3600000);
 assert.equal(await (await adminNotices(req(input,cookie),options)).json().then(x=>x.status),'already-published');
 const important={...input,id:randomUUID(),type:'security',importance:'important',delivery:'push',ttlHours:24};
 assert.equal((await adminNotices(req(important,cookie),options)).status,201);
 assert.equal(pushed.length,1);
 assert.deepEqual(pushed[0].opts,{title:important.title,body:important.body,priority:'high',ttlSeconds:86400});
});
test('high-priority FCM shows generic, bounded notices when the app is closed',async()=>{
 const {generateKeyPairSync}=await import('node:crypto');
 const pair=generateKeyPairSync('rsa',{modulusLength:2048});
 const account={type:'service_account',project_id:'notice-project',client_email:'notices@notice-project.iam.gserviceaccount.com',
  private_key:pair.privateKey.export({format:'pem',type:'pkcs8'})};
 let calls=0;
 const sent=await pushNotice(randomUUID(),{
  env:{CLOUD_NOTICE_FCM_SERVICE_ACCOUNT_JSON:JSON.stringify(account)},
  priority:'high',ttlSeconds:21600,
  fetchImpl:async(_url,options)=>{
   if(++calls===1)return Response.json({token_type:'Bearer',access_token:'synthetic'});
   const msg=JSON.parse(options.body).message;
   assert.equal(msg.android.priority,'high');
   assert.equal(msg.android.ttl,'21600s');
   assert.equal(msg.notification.title,'SP-DECODE');
    assert.equal(msg.notification.body,'Nuevo aviso disponible');
   assert.deepEqual(Object.keys(msg.data),['noticeId']);
   return Response.json({name:'sent-for-test'});
  }
 });
 assert.equal(sent,'push');
 assert.equal(calls,2);
 await assert.rejects(pushNotice(randomUUID(),{env:{},priority:'emergency'}),/PUSH_INVALID/);
 await assert.rejects(pushNotice(randomUUID(),{env:{},ttlSeconds:86401}),/PUSH_INVALID/);
});


test('private account FCM messages cannot leak plaintext or target a public topic',async()=>{
 const {generateKeyPairSync}=await import('node:crypto');
 const pair=generateKeyPairSync('rsa',{modulusLength:2048});
 const account={type:'service_account',project_id:'notice-project',
   client_email:'notices@notice-project.iam.gserviceaccount.com',
   private_key:pair.privateKey.export({format:'pem',type:'pkcs8'})};
 const token='fcm_token:APA91_'+('x'.repeat(100));
 let calls=0;
 const result=await pushNotice(randomUUID(),{env:{CLOUD_NOTICE_FCM_SERVICE_ACCOUNT_JSON:JSON.stringify(account)},
   targetToken:token,privateKind:'support',priority:'high',fetchImpl:async(_url,opts)=>{
    if(++calls===1)return Response.json({token_type:'Bearer',access_token:'synthetic'});
    const body=JSON.parse(opts.body);
    assert.equal(body.message.token,token);
    assert.equal(body.message.topic,undefined);
    assert.equal(body.message.notification.body,'Nueva respuesta de soporte');
    assert.deepEqual(Object.keys(body.message.data).sort(),['kind','noticeId']);
    assert.equal(body.message.android.notification.channel_id,'account-alerts-v1');
    return Response.json({name:'safe-account-notice'});
   }});
 assert.equal(result,'push');assert.equal(calls,2);
 await assert.rejects(pushNotice(randomUUID(),{env:{},targetToken:'INVALID',privateKind:'support'}),/PUSH_INVALID/);
 await assert.rejects(pushNotice(randomUUID(),{env:{},targetToken:token}),/PUSH_INVALID/);
 // Real text must never ride a private push, and public text is bounded.
 await assert.rejects(pushNotice(randomUUID(),{env:{},targetToken:token,privateKind:'support',
  title:'Secreto',body:'No debe salir'}),/PUSH_INVALID/);
 await assert.rejects(pushNotice(randomUUID(),{env:{},title:'x'.repeat(81),body:'ok'}),/PUSH_INVALID/);
 await assert.rejects(pushNotice(randomUUID(),{env:{},title:'Solo título'}),/PUSH_INVALID/);
});
