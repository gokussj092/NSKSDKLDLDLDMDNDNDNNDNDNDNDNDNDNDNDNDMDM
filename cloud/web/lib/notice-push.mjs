import {createPrivateKey,createSign} from 'node:crypto';
const TOKEN='https://oauth2.googleapis.com/token';
const encode=value=>Buffer.from(JSON.stringify(value)).toString('base64url');
export function pushAccount(env=process.env) {
  try {
    const a=JSON.parse(env.CLOUD_NOTICE_FCM_SERVICE_ACCOUNT_JSON||'null');
    return a?.type==='service_account' && /^[a-z][a-z0-9-]{4,60}$/.test(a.project_id) &&
      /^[^\s@]+@[^\s@]+\.iam\.gserviceaccount\.com$/.test(a.client_email) &&
      typeof a.private_key==='string' ? a:null;
  }catch{return null;}
}
/** Admin uses an independent Firebase project and service account, never a fallback. */
export function adminPushAccount(env=process.env){
 const account=pushAccount({...env,CLOUD_NOTICE_FCM_SERVICE_ACCOUNT_JSON:env.CLOUD_ADMIN_FCM_SERVICE_ACCOUNT_JSON||''});
 if(!account)return null;
 const online=pushAccount(env),onlineProject=env.CLOUD_NOTICE_FCM_PROJECT_ID||online?.project_id||'sp-decode-android';
 const project=env.CLOUD_ADMIN_FCM_PROJECT_ID||account.project_id;
 if(project!==account.project_id||project===onlineProject||account.project_id===online?.project_id||
    account.client_email===online?.client_email||account.private_key===online?.private_key)return null;
 return account;
}
export const pushNotice=(id,options={})=>deliverPush(id,options,false);
export const pushAdminNotice=(id,options={})=>deliverPush(id,options,true);
const cleanText=(s,max)=>typeof s==='string'&&s.trim().length>0&&s===s.trim()&&
 s.length<=max&&!/[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(s);
/**
 * Public panel announcements carry their real title/body so Android shows
 * them directly in the notification shade while the app is closed.
 * Private account/admin notices never carry text: they stay generic and the
 * content is fetched with the device-bound session.
 */
async function deliverPush(id,{env=process.env,fetchImpl=fetch,validateOnly=false,
 priority='normal',ttlSeconds=86400,targetToken=null,privateKind=null,
 title=null,body=null}={},admin=false) {
  // Public topic announcements and private account tokens have distinct payload
  // types. Only authenticated backend callers can supply a device token.
  if((targetToken!==null&&!/^[A-Za-z0-9:_-]{32,512}$/.test(targetToken))||
     (privateKind!==null&&!['support','purchase','security','service'].includes(privateKind))||
     (targetToken===null)!==(privateKind===null))throw Error('PUSH_INVALID');
  if(!/^[0-9a-f-]{36}$/.test(id)||typeof validateOnly!=='boolean'||
    !['normal','high'].includes(priority)||!Number.isInteger(ttlSeconds)||
    ttlSeconds<0||ttlSeconds>86400)throw Error('PUSH_INVALID');
  if(admin&&(!targetToken||!privateKind))throw Error('PUSH_INVALID');
  // Real text is only for public topic announcements. A private/admin push
  // that tries to carry text is rejected instead of leaking it to FCM.
  if((title===null)!==(body===null)||
     (title!==null&&(!cleanText(title,80)||!cleanText(body,500)||targetToken||privateKind||admin)))
    throw Error('PUSH_INVALID');
  const account=admin?adminPushAccount(env):pushAccount(env);if(!account)return 'periodic';
  const targetProject=admin?account.project_id:(env.CLOUD_NOTICE_FCM_PROJECT_ID||account.project_id);
  if(!/^[a-z][a-z0-9-]{4,60}$/.test(targetProject))throw Error('PUSH_INVALID');
  const now=Math.floor(Date.now()/1000);
  const unsigned=encode({alg:'RS256',typ:'JWT'})+'.'+encode({iss:account.client_email,aud:TOKEN,
    scope:'https://www.googleapis.com/auth/firebase.messaging',iat:now,exp:now+300});
  const signer=createSign('RSA-SHA256');signer.update(unsigned);signer.end();
  const assertion=unsigned+'.'+signer.sign(createPrivateKey(account.private_key)).toString('base64url');
  const response=await fetchImpl(TOKEN,{method:'POST',redirect:'error',signal:AbortSignal.timeout(8000),
    headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion}).toString()});
  if(!response.ok)throw Error('PUSH_UNAVAILABLE');
  const auth=await response.json();
  if(typeof auth.access_token!=='string'||auth.access_token.length>8192||auth.token_type?.toLowerCase()!=='bearer')throw Error('PUSH_UNAVAILABLE');
  const sent=await fetchImpl('https://fcm.googleapis.com/v1/projects/'+targetProject+'/messages:send',{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(8000),
    headers:{'Authorization':'Bearer '+auth.access_token,'Content-Type':'application/json'},
    body:JSON.stringify({...(validateOnly?{validate_only:true}:{}),message:{
      ...(targetToken?{token:targetToken}:{topic:'spdecode-notices-v1'}),
      // Android presents the notification automatically in the background.
      // Public announcements show the real panel title/body. No personal
      // messages, purchases or account data are ever sent to FCM.
      notification:title!==null?{title,body}:{title:admin?'SP-DECODE Admin':'SP-DECODE',body:admin?
        'Tienes una actualización administrativa':privateKind==='support'?
        'Nueva respuesta de soporte':privateKind==='purchase'?
        'Actualización de tu compra':privateKind==='security'?
        'Aviso de seguridad de tu cuenta':'Nuevo aviso disponible'},
      data:admin?{noticeId:id,kind:'admin'}:privateKind?{noticeId:id,kind:'account'}:{noticeId:id},
      android:{priority,ttl:ttlSeconds+'s',...(admin?{restricted_package_name:'com.ghostdeveloper.spdecode.admin'}:{restricted_package_name:'com.ghostdeveloper.spdecode'}),
        notification:{channel_id:admin?'admin-alerts-v1':privateKind?'account-alerts-v1':'service-notices-chime-v2',
          tag:id}}
    }})});
  if(!sent.ok)throw Error('PUSH_UNAVAILABLE');
  return 'push';
}
