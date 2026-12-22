import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {privileges,can} from '../lib/commerce/staff.mjs';
import {CUSTOM_PERMISSION_KEYS} from '../lib/commerce/staff-roles.mjs';

const read=rel=>readFile(new URL('../'+rel,import.meta.url),'utf8');

test('support and admin can read error sections, billing cannot',()=>{
 for(const role of ['owner','admin','support'])
  assert.equal(can({role,mustChangePassword:false},'errors.read'),true,role);
 for(const role of ['moderator','billing'])
  assert.equal(can({role,mustChangePassword:false},'errors.read'),false,role);
 assert.equal(can({role:'support',mustChangePassword:true},'errors.read'),false);
 assert.ok(privileges('support').includes('errors.read'));
 assert.ok(CUSTOM_PERMISSION_KEYS.includes('errors.read'));
});

test('error read APIs accept errors.read and keep writes owner-only',async()=>{
 const c6=await read('lib/c6-admin-api.mjs');
 const c9=await read('lib/c9-admin-diagnostics.mjs');
 // Read endpoints go through the shared read gate (401 vs 403).
 assert.match(c6,/reportRequest[\s\S]*?errorsReadAccess\(request,\{redis\}\)/);
 assert.match(c6,/observabilityRequest[\s\S]*?errorsReadAccess\(request,\{redis\}\)/);
 assert.match(c9,/adminDiagnosticsRequest[\s\S]*?errorsReadAccess\(request,\{redis\}\)/);
 assert.match(c6,/canWriteErrors:access\.principal\.owner===true/);
 assert.match(c9,/canWriteErrors:access\.principal\.owner===true/);
 // Destructive / mutating error actions still require the owner session.
 for(const fn of ['resetErrorsRequest','purgeErrorsRequest',
   'clearAlertsRequest','pauseAlertsRequest']){
  const body=c6.slice(c6.indexOf('export async function '+fn));
  assert.match(body.slice(0,700),/authenticateAdmin\(redis,request,cfg\)/,fn);
  assert.doesNotMatch(body.slice(0,700),/errorsReadAccess/,fn);
 }
 const action=c9.slice(c9.indexOf('adminDiagnosticsActionRequest'));
 assert.match(action.slice(0,900),/authenticateAdmin\(redis,request\)/);
 assert.doesNotMatch(action.slice(0,900),/errorsReadAccess/);
});

test('expired session hard-redirects to login instead of polling in a loop',async()=>{
 const session=await read('app/admin/admin-session.jsx');
 assert.match(session,/window\.location\.replace\("\/admin\/login\?expired=1"\)/);
 assert.match(session,/if\(typeof window==="undefined"\|\|redirecting\)return;/);
 const nav=await read('app/admin/admin-nav.jsx');
 assert.match(nav,/if\(r\.status===401\)\{redirectToAdminLogin\(\);return null;\}/);
 assert.match(nav,/'\/admin\/diagnostics':'errors\.read'/);
 assert.match(nav,/'\/admin\/observability':'errors\.read'/);
 assert.match(nav,/'\/admin\/reports':'errors\.read'/);
 assert.match(nav,/'\/admin\/alerts':'errors\.read'/);
 assert.match(nav,/'\/admin\/performance':'errors\.read'/);
 for(const rel of ['app/admin/admin-support.jsx',
   'app/admin/admin-diagnostics.jsx','app/admin/admin-observability.jsx',
   'app/admin/admin-report.jsx']){
  const src=await read(rel);
  assert.match(src,/redirectToAdminLogin\(\)/,rel);
  assert.doesNotMatch(src,/router\.replace\(["']\/admin\/login["']\)/,rel);
 }
 const login=await read('app/admin/login/admin-login.jsx');
 assert.match(login,/Tu sesión expiró\. Vuelve a iniciar sesión\./);
});

test('read-only error viewers do not see write controls',async()=>{
 const diagnostics=await read('app/admin/admin-diagnostics.jsx');
 assert.match(diagnostics,/\{data\?\.canWriteErrors&&<><h3>/);
 const observability=await read('app/admin/admin-observability.jsx');
 assert.match(observability,/\{data\?\.canWriteErrors&&<div className="sp-admin-toolbar-actions">/);
 const report=await read('app/admin/admin-report.jsx');
 assert.match(report,/view==="reports"&&canWriteErrors&&<button/);
 assert.match(report,/view==="reports"&&canWriteErrors&&<section className="admin-card sp-admin-purge-panel"/);
 assert.match(report,/onReset=\{canWriteErrors\?resetErrors:null\}/);
});

test('support inbox does not shadow the i18n t() with the thread',async()=>{
 const support=await read('app/admin/admin-support.jsx');
 // Regression: visible.map(t=>...) made t('support.unread') call the thread
 // object whenever a thread was unread/escalated/suspended, crashing the
 // whole inbox right after a fresh login.
 assert.match(support,/visible\.map\(thread=>\{/);
 assert.doesNotMatch(support,/visible\.map\(t=>/);
 assert.match(support,/\(thread\.unread\|\|0\)>0\?', '\+t\('support\.unread'/);
});

test('staff overview renders principal-only session payload',async()=>{
 const dash=await read('app/admin/admin-dashboard.jsx');
 assert.match(dash,/if\(data\?\.staff\)\{/);
 assert.match(dash,/data\.principal\?\.capabilities/);
 assert.doesNotMatch(dash,/data\.metrics\./);
 assert.doesNotMatch(dash,/data\.services\./);
 assert.match(dash,/if\(response\.status===401\)\{redirectToAdminLogin\(\);return;\}/);
 assert.match(dash,/mustChangePassword\)\{redirectToStaffPassword\(\);return;\}/);
});
