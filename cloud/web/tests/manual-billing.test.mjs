import test from 'node:test';
import assert from 'node:assert/strict';
import {refundEligible,refundableCredits,REFUND_WINDOW_MS}
 from '../lib/commerce/manual-billing.mjs';
const now=Date.parse('2026-12-24T20:00:00Z');
const order=(over={})=>({status:'paid',product_id:'analysis-credits',
 paid_at:new Date(now-3600e3).toISOString(),...over});
test('refund only credits/ad-free within 8 hours',()=>{
 assert.equal(refundEligible(order(),now),true);
 assert.equal(refundEligible(order({product_id:'ads-free'}),now),true);
 assert.equal(refundEligible(order({product_id:'api-ip'}),now),false);
 assert.equal(refundEligible(order({
  paid_at:new Date(now-REFUND_WINDOW_MS).toISOString()}),now),false);
 assert.equal(refundEligible(order({
  paid_at:new Date(now-REFUND_WINDOW_MS+1000).toISOString()}),now),true);
 assert.equal(refundEligible(order({status:'refunded'}),now),false);
});
test('credits refundable only when unspent',()=>{
 assert.equal(refundableCredits({granted:5,balance:5,held:0}),5);
 assert.equal(refundableCredits({granted:5,balance:2,held:0}),2);
 assert.equal(refundableCredits({granted:5,balance:2,held:2}),0);
 assert.equal(refundableCredits({granted:5,balance:0,held:0}),0);
 assert.equal(refundableCredits({granted:5,alreadyRefunded:5,balance:5}),0);
 assert.equal(refundableCredits({granted:1,balance:9,held:0}),1);
});
