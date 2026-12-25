import {randomUUID,createHash} from 'node:crypto';
import {database,transaction} from './db.mjs';
import {fail} from './config.mjs';
import {creditBalance} from './credits.mjs';
const LIVE=()=>process.env.SPDECODE_PAYMENTS_LIVE==='true';
const UUID=/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const validId=x=>typeof x==='string'&&x.length>=8&&x.length<=80&&/^[\w-]+$/.test(x);
const cleanNote=x=>{if(x===undefined||x===null||x==='')return null;
 if(typeof x!=='string'||x.trim().length>160||/[\u0000-\u001f\u007f]/.test(x))fail('INVALID_REQUEST');
 return x.trim();};
export const REFUND_WINDOW_MS=8*3600*1000;
export function refundEligible(order,now=Date.now()){
 if(!order||order.status!=='paid'||!['analysis-credits','ads-free'].includes(order.product_id))return false;
 const paid=new Date(order.paid_at||order.created_at).getTime();
 return Number.isFinite(paid)&&now-paid>=0&&now-paid<REFUND_WINDOW_MS;
}
// Only credits still unspent can be refunded: never drive the balance
// negative and never claw back a credit already consumed by an analysis.
export function refundableCredits({granted=0,alreadyRefunded=0,balance=0,held=0}={}){
 const remaining=Math.max(0,granted-alreadyRefunded);
 const unspent=Math.max(0,balance-held);
 return Math.min(remaining,unspent);
}
async function audit(client,principal,action,target){
 await client.query(`INSERT INTO spdecode_shop.staff_audit
  (id,actor_id,actor_role,action,target_id) VALUES($1,$2,$3,$4,$5)`,
  [randomUUID(),principal.id,principal.role,action,target]);
}
/** Manual credit sale (e.g. Binance transfer verified by the owner).
 * Recorded as a paid manual order so it is auditable and refundable
 * under the same 8-hour rule as provider purchases. */
export async function grantManualCredits(principal,input,{db=database()}={}){
 if(!input||typeof input!=='object'||Array.isArray(input))fail('INVALID_REQUEST');
 const {accountId,credits,idempotencyKey}=input,note=cleanNote(input.note);
 if(!validId(accountId)||!Number.isInteger(credits)||credits<1||credits>100||
    typeof idempotencyKey!=='string'||!UUID.test(idempotencyKey))fail('INVALID_REQUEST');
 const live=LIVE(),digest=createHash('sha256')
  .update(JSON.stringify(['manual-credits',accountId,credits,note,live])).digest('hex');
 return transaction(async client=>{
  const user=(await client.query('SELECT id FROM shop_user WHERE id=$1 FOR UPDATE',[accountId])).rows[0];
  if(!user)fail('USER_NOT_FOUND',404);
  const existing=(await client.query(
   'SELECT * FROM spdecode_shop.orders WHERE account_id=$1 AND idempotency_key=$2 FOR UPDATE',
   [accountId,idempotencyKey])).rows[0];
  if(existing){
   if(existing.request_digest!==digest||existing.provider!=='manual')fail('IDEMPOTENCY_CONFLICT',409);
   return {orderId:existing.id,credits,status:existing.status,duplicate:true,
    balance:(await creditBalance(accountId,{db:client,live})).available};
  }
  const orderId=randomUUID();
  await client.query(`INSERT INTO spdecode_shop.orders
   (id,account_id,product_id,product_snapshot,quote,provider,idempotency_key,
    request_digest,payment_live,status,paid_at)
   VALUES($1,$2,'analysis-credits',$3,$4,'manual',$5,$6,$7,'paid',now())`,
   [orderId,accountId,{credits,manual:true,note},
    {total:credits*100,currency:'USD',manual:true},idempotencyKey,digest,live]);
  await client.query(`INSERT INTO spdecode_shop.credit_ledger
   (id,account_id,order_id,movement_kind,delta,payment_live)
   VALUES($1,$2,$3,'grant',$4,$5) ON CONFLICT(order_id,movement_kind) DO NOTHING`,
   [randomUUID(),accountId,orderId,credits,live]);
  await audit(client,principal,'credits_manual_grant',accountId);
  return {orderId,credits,status:'paid',
   balance:(await creditBalance(accountId,{db:client,live})).available};
 },db);
}
/** Refund within 8 hours, only for credits / ad-free.
 * Credits: only the unspent remainder is removed. Ad-free: the
 * entitlement from that order is revoked. The money itself is returned
 * outside the panel (manual transfer / provider); this records it and
 * removes the benefit exactly once. */
export async function refundOrder(principal,input,{db=database(),now=Date.now()}={}){
 if(!input||typeof input!=='object'||Array.isArray(input))fail('INVALID_REQUEST');
 const {orderId}=input,note=cleanNote(input.note);
 if(typeof orderId!=='string'||!UUID.test(orderId))fail('INVALID_REQUEST');
 return transaction(async client=>{
  const order=(await client.query(
   'SELECT * FROM spdecode_shop.orders WHERE id=$1 FOR UPDATE',[orderId])).rows[0];
  if(!order)fail('ORDER_NOT_FOUND',404);
  if(!['analysis-credits','ads-free'].includes(order.product_id))
   fail('REFUND_NOT_AVAILABLE',409);
  if(order.status==='refunded')fail('ALREADY_REFUNDED',409);
  if(!refundEligible(order,now))fail('REFUND_WINDOW_EXPIRED',409);
  const user=(await client.query('SELECT id FROM shop_user WHERE id=$1 FOR UPDATE',
   [order.account_id])).rows[0];
  if(!user)fail('USER_NOT_FOUND',404);
  let refundedCredits=0;
  if(order.product_id==='analysis-credits'){
   const sums=(await client.query(`SELECT
     COALESCE(SUM(delta) FILTER (WHERE movement_kind='grant'),0)::integer AS granted,
     COALESCE(-SUM(delta) FILTER (WHERE movement_kind='refund'),0)::integer AS refunded
     FROM spdecode_shop.credit_ledger WHERE order_id=$1`,[orderId])).rows[0];
   const state=await creditBalance(order.account_id,{db:client,live:order.payment_live});
   refundedCredits=refundableCredits({granted:sums.granted,
    alreadyRefunded:sums.refunded,balance:state.balance,held:state.held});
   if(refundedCredits<1)fail('CREDITS_ALREADY_SPENT',409);
   await client.query(`INSERT INTO spdecode_shop.credit_ledger
    (id,account_id,order_id,movement_kind,delta,payment_live)
    VALUES($1,$2,$3,'refund',$4,$5) ON CONFLICT(order_id,movement_kind) DO NOTHING`,
    [randomUUID(),order.account_id,orderId,-refundedCredits,order.payment_live]);
  }else{
   await client.query(
    "UPDATE spdecode_shop.entitlements SET status='revoked' WHERE order_id=$1",[orderId]);
  }
  await client.query(`UPDATE spdecode_shop.orders
   SET status='refunded',refunded_at=now(),
   product_snapshot=product_snapshot||$2::jsonb WHERE id=$1`,
   [orderId,JSON.stringify({refundNote:note,refundedCredits})]);
  await audit(client,principal,'order_refunded',order.account_id);
  return {orderId,status:'refunded',productId:order.product_id,refundedCredits,
   balance:(await creditBalance(order.account_id,
    {db:client,live:order.payment_live})).available};
 },db);
}
