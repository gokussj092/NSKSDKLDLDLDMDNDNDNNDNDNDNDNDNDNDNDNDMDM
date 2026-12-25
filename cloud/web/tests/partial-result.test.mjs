import assert from "node:assert/strict";
import {test} from "node:test";
import {allowsHonestPartial,contradictsComplete,honestPartialDocument,normalizePartialResult} from "../lib/partial-result.mjs";

// CAT 163: honest partials are delivered labelled "(Parcial)" on
// every route (live/file/text/cloud) when the document proves sealed
// fields remain; anything else partial-shaped stays rejected.
const doc=(extra={})=>({Servers:[{Name:"synthetic"}],Version:"1",
  decryptionStatus:{complete:false,unresolvedFields:3,
    locations:["Servers[0].Payload"]},...extra});
const result=(structuredJson,extra={})=>({status:"success",isPartial:true,
  warnings:["ENCRYPTED_FIELDS_PENDING"],structuredJson,
  rawText:JSON.stringify(structuredJson),...extra});

test("live partials pass without a closed provider list",()=>{
  for(const providerId of ["bee-vpn","deeptune-vpn","at-net-vpn","reg-tunnel",
      "mm-tunnel","katiba-vpn","teamhz-plus","shield-tunnel","maya-tun-pro",
      "kays-vpn","some-future-vpn"])
    assert.equal(allowsHonestPartial("server-vpn",{providerId},
      result(doc(),{kind:"vpn_catalog",providerId})),true,providerId);
  // Sealed-fields equivalents: list, count, failed count.
  for(const status of [{complete:false,sealedFields:["a.b"]},
      {complete:false,sealedFields:2},{complete:false,failed:1},
      {complete:false,failed_fields:["x"]},
      {complete:false,unresolvedFields:0,missing:["preset_configs"]}])
    assert.equal(allowsHonestPartial("server-vpn",{providerId:"bee-vpn"},
      result(doc({decryptionStatus:status}),{kind:"vpn_catalog",providerId:"bee-vpn"})),true);
  // Multisource bundle (Edoz/AboWaged shape): top-level complete:false.
  const bundle={provider:"edoz-tunnel-pro",complete:false,
    catalogs:{servers:{Servers:[{Name:"s"}]}}};
  assert.equal(allowsHonestPartial("server-vpn",{providerId:"edoz-tunnel-pro"},
    result(bundle,{kind:"vpn_catalog",providerId:"edoz-tunnel-pro"})),true);
  // MK Tunnel: 0 sealed, local preset_configs absent from live doc.
  const mk={servers:{all:[{id:"1"}]},preset_configs:[],
    decryptionStatus:{complete:false,unresolvedFields:0}};
  assert.equal(allowsHonestPartial("server-vpn",{providerId:"mk-tunnel-vpn"},
    result(mk,{kind:"vpn_catalog",providerId:"mk-tunnel-vpn"})),true);
  // DocNet shape kept (card disabled in the catalog).
  const docnet={configs:[{id:"1"}],total:1};
  assert.equal(allowsHonestPartial("server-vpn",{providerId:"docnet-vpn"},
    result(docnet,{kind:"vpn_catalog",providerId:"docnet-vpn"})),true);
});

test("file, text and cloud partials pass in the same strict shape",()=>{
  for(const format of ["awg","osp","letsvpngo","noypivpn","cld","maya","xtun",
      "mina","mega","sa","st","1ftnl","kvpn","onessh","flex","tcx"])
    assert.equal(allowsHonestPartial("file",{format},
      result(doc(),{format})),true,format);
  assert.equal(allowsHonestPartial("text",{text:"x://synthetic"},
    result(doc(),{kind:"text"})),true);
  assert.equal(allowsHonestPartial("catalog",{},
    result(doc(),{kind:"nur_catalog"})),true);
});

test("invalid partial shapes stay rejected",()=>{
  const base=()=>result(doc(),{kind:"vpn_catalog",providerId:"bee-vpn"});
  const edits=[
    x=>{x.warnings=[];},
    x=>{x.warnings.push("OTHER_FAILURE");},
    x=>{x.warnings=["PARTIAL_SOURCE_FAILURE"];},
    x=>{x.isPartial=false;},
    x=>{x.status="error";},
    x=>{x.providerId="other-vpn";},
    x=>{x.kind="text";},
    x=>{x.structuredJson.decryptionStatus.complete=true;},
    x=>{x.structuredJson.decryptionStatus={complete:false,unresolvedFields:0};
        x.rawText=JSON.stringify(x.structuredJson);},
    x=>{x.structuredJson.decryptionStatus={complete:false,unresolvedFields:"3"};
        x.rawText=JSON.stringify(x.structuredJson);},
    x=>{x.structuredJson.decryptionStatus={complete:false,unresolvedFields:-1};
        x.rawText=JSON.stringify(x.structuredJson);},
    x=>{delete x.structuredJson.decryptionStatus;
        x.rawText=JSON.stringify(x.structuredJson);},
    x=>{x.rawText=x.rawText.slice(0,-5);},
    x=>{x.rawText=JSON.stringify({...x.structuredJson,Version:"2"});},
    x=>{x.structuredJson=["not","a","record"];x.rawText=JSON.stringify(x.structuredJson);},
    x=>{x.structuredJson={decryptionStatus:{complete:false,unresolvedFields:1}};
        x.rawText=JSON.stringify(x.structuredJson);},
  ];
  for(const edit of edits){
    const value=base();edit(value);
    assert.equal(allowsHonestPartial("server-vpn",{providerId:"bee-vpn"},value),false);
  }
  // Format/provider consistency on file and text routes.
  assert.equal(allowsHonestPartial("file",{format:"awg"},
    result(doc(),{format:"osp"})),false);
  assert.equal(allowsHonestPartial("text",{text:"x://y"},
    result(doc(),{kind:"text",providerId:"bee-vpn"})),false);
  assert.equal(allowsHonestPartial("file",{format:"awg"},
    result(doc(),{kind:"text",format:"awg"})),false);
});

test("complete claims contradicting sealed-field evidence are caught",()=>{
  assert.equal(contradictsComplete(result(doc(),{isPartial:false,warnings:[]})),true);
  assert.equal(contradictsComplete(result(doc({decryptionStatus:
    {complete:true,unresolvedFields:0}}),{isPartial:false,warnings:[]})),false);
  assert.equal(contradictsComplete(result({Servers:[]},
    {isPartial:false,warnings:[]})),false);
  // A bare complete:false with no evidence never breaks a file route.
  assert.equal(honestPartialDocument({complete:false,servers:{}}),false);
  assert.equal(honestPartialDocument({complete:false,servers:{}},null,true),true);
});

test("sealedFields-only partials gain unresolvedFields, nothing removed",()=>{
  // Singapore Plus/KSH/VIP shape rejected by app 1.1.52/1.1.53.
  const sealed=result(doc({decryptionStatus:{complete:false,sealedFields:304}}),
    {kind:"vpn_catalog",providerId:"singapore-plus-vpn"});
  normalizePartialResult(sealed);
  assert.deepEqual(sealed.structuredJson.decryptionStatus,
    {complete:false,sealedFields:304,unresolvedFields:304});
  assert.deepEqual(JSON.parse(sealed.rawText),sealed.structuredJson);
  assert.equal(allowsHonestPartial("server-vpn",
    {providerId:"singapore-plus-vpn"},sealed),true);
  // List evidence counts its entries; aliases normalize the same way.
  for(const [status,expected] of [
      [{complete:false,sealedFields:["a.b","c.d"]},2],
      [{complete:false,failedFields:5},5],
      [{complete:false,sealed:7},7]]){
    const value=result(doc({decryptionStatus:status}),
      {kind:"vpn_catalog",providerId:"ksh-vpn"});
    normalizePartialResult(value);
    assert.equal(value.structuredJson.decryptionStatus.unresolvedFields,expected);
    assert.deepEqual(JSON.parse(value.rawText),value.structuredJson);
  }
  // Already-normalized, complete and parity-broken results untouched.
  const ok=result(doc(),{kind:"vpn_catalog",providerId:"bee-vpn"});
  const okRaw=ok.rawText;normalizePartialResult(ok);
  assert.equal(ok.rawText,okRaw);
  assert.equal(ok.structuredJson.decryptionStatus.unresolvedFields,3);
  const complete=result(doc({decryptionStatus:{complete:true,sealedFields:0}}),
    {kind:"vpn_catalog",providerId:"bee-vpn"});
  normalizePartialResult(complete);
  assert.equal(complete.structuredJson.decryptionStatus.unresolvedFields,undefined);
  const broken=result(doc({decryptionStatus:{complete:false,sealedFields:2}}),
    {kind:"vpn_catalog",providerId:"bee-vpn"});
  broken.rawText=JSON.stringify({Servers:[]});
  normalizePartialResult(broken);
  assert.equal(broken.structuredJson.decryptionStatus.unresolvedFields,undefined);
});
