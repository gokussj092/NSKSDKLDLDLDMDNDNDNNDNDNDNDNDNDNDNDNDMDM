import {userDirectory,userDetail} from './users-admin.mjs';
import {grantManualCredits,refundOrder} from './manual-billing.mjs';
import {requirePanel} from './staff.mjs';
import {safe,reply,fail,jsonBody,requireOrigin} from './config.mjs';
export const adminUsersRequest=request=>safe(async()=>{
 if(request.method==='POST'){
  // Manual credits / refunds: billing.write only (owner + billing role).
  const principal=await requirePanel(request,'billing.write');
  requireOrigin(request);
  const body=await jsonBody(request,4096);
  if(!body||typeof body!=='object'||Array.isArray(body))fail('INVALID_REQUEST');
  if(body.action==='grant-credits')
   return reply(await grantManualCredits(principal,body));
  if(body.action==='refund-order')
   return reply(await refundOrder(principal,body));
  fail('INVALID_REQUEST');
 }
 const principal=await requirePanel(request,'users.read');
 if(request.method!=='GET')fail('METHOD_NOT_ALLOWED',405);
 const url=new URL(request.url),params=url.searchParams;
 if([...params.keys()].some(x=>!['q','page','id'].includes(x)))fail('INVALID_REQUEST');
 if(params.has('id')){
   if(params.has('q')||params.has('page'))fail('INVALID_REQUEST');
   return reply(await userDetail(principal,params.get('id')));
 }
 const page=params.get('page')??'0';
 if(!/^(0|[1-9]\d{0,3})$/.test(page))fail('INVALID_REQUEST');
 return reply(await userDirectory({search:params.get('q')||'',page:Number(page)}));
});
