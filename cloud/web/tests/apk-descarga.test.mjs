import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';

import {
  APK_MAX_TTL_SECONDS,
  apkDownloadResponse,
  effectiveExpiresAt,
  listStoredApks,
  parseRange,
} from '../lib/apk-descarga.mjs';

const NOW = 1_800_000_000;
const TOKEN = 'A'.repeat(43);
const PAYLOAD = Buffer.from('fake-apk-bytes-0123456789');

async function fixture(t, overrides = {}) {
  const root = await mkdtemp(join(tmpdir(), 'apk-descarga-'));
  const entry = {
    fileName: 'Mi App.apk',
    size: PAYLOAD.length,
    sha256: createHash('sha256').update(PAYLOAD).digest('hex'),
    createdAt: NOW,
    expiresAt: NOW + APK_MAX_TTL_SECONDS,
    ...overrides,
  };
  await writeFile(join(root, `${TOKEN}.apk`), PAYLOAD);
  await writeFile(join(root, `${TOKEN}.json`), JSON.stringify(entry));
  return root;
}

const request = (init = {}) =>
  new Request(`https://spdecode.xyz/apk-descarga/${TOKEN}`, init);

test('serves the APK as an attachment with safe headers', async (t) => {
  const root = await fixture(t);
  const response = await apkDownloadResponse(request(), TOKEN, {root, nowSeconds: NOW});
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'),
    'application/vnd.android.package-archive');
  assert.match(response.headers.get('content-disposition'),
    /attachment; filename="Mi App\.apk"/);
  assert.equal(response.headers.get('content-length'), String(PAYLOAD.length));
  assert.equal(response.headers.get('cache-control'), 'private, no-store');
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(response.headers.get('x-robots-tag'), 'noindex, nofollow');
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), PAYLOAD);
});

test('unknown, malformed and traversal tokens are 404 (no listing)', async (t) => {
  const root = await fixture(t);
  for (const token of ['B'.repeat(43), 'short', '../etc/passwd', '', TOKEN + 'x']) {
    const response = await apkDownloadResponse(request(), token, {root, nowSeconds: NOW});
    assert.equal(response.status, 404, token);
  }
});

test('expired link is 410', async (t) => {
  const root = await fixture(t, {expiresAt: NOW - 1});
  const response = await apkDownloadResponse(request(), TOKEN, {root, nowSeconds: NOW});
  assert.equal(response.status, 410);
});

test('12-hour maximum caps legacy 7-day entries', async (t) => {
  assert.equal(APK_MAX_TTL_SECONDS, 12 * 3600);
  assert.equal(
    effectiveExpiresAt({createdAt: NOW, expiresAt: NOW + 7 * 24 * 3600}),
    NOW + APK_MAX_TTL_SECONDS);
  // Stored 13 h ago with expiresAt 6 days ahead: already gone.
  const old = await fixture(t, {
    createdAt: NOW - 13 * 3600, expiresAt: NOW + 6 * 24 * 3600});
  assert.equal(
    (await apkDownloadResponse(request(), TOKEN, {root: old, nowSeconds: NOW})).status,
    410);
  // Exactly at createdAt + 12 h it is expired too.
  const boundary = await fixture(t, {
    createdAt: NOW - APK_MAX_TTL_SECONDS, expiresAt: NOW + 6 * 24 * 3600});
  assert.equal(
    (await apkDownloadResponse(request(), TOKEN, {root: boundary, nowSeconds: NOW})).status,
    410);
  // Stored 11 h ago: still downloadable for its last hour.
  const fresh = await fixture(t, {
    createdAt: NOW - 11 * 3600, expiresAt: NOW + 6 * 24 * 3600});
  assert.equal(
    (await apkDownloadResponse(request(), TOKEN, {root: fresh, nowSeconds: NOW})).status,
    200);
});

test('listStoredApks lists Telegram APKs without tokens, newest first', async (t) => {
  const root = await fixture(t, {
    fileName: 'vieja.apk',
    createdAt: NOW - 3600,
    expiresAt: NOW + 6 * 24 * 3600, // legacy: effective expiry caps at +12 h
  });
  const newer = 'B'.repeat(43);
  await writeFile(join(root, `${newer}.apk`), PAYLOAD);
  await writeFile(join(root, `${newer}.json`), JSON.stringify({
    fileName: 'nueva.apk', size: PAYLOAD.length,
    sha256: createHash('sha256').update(PAYLOAD).digest('hex'),
    createdAt: NOW, expiresAt: NOW + APK_MAX_TTL_SECONDS,
  }));
  // Corrupt metadata, orphan metadata and foreign files are skipped.
  await writeFile(join(root, `${'C'.repeat(43)}.json`), 'not json');
  await writeFile(join(root, `${'D'.repeat(43)}.json`), JSON.stringify({
    fileName: 'huerfana.apk', size: 1, sha256: '0'.repeat(64),
    createdAt: NOW, expiresAt: NOW + 3600,
  }));
  await writeFile(join(root, 'notas.txt'), 'hola');
  const result = await listStoredApks({root});
  assert.equal(result.storedApkCount, 2);
  assert.equal(result.storedApkTotalBytes, PAYLOAD.length * 2);
  assert.deepEqual(result.storedApks.map((a) => a.fileName),
    ['nueva.apk', 'vieja.apk']);
  assert.equal(result.storedApks[0].origin, 'telegram');
  assert.equal(result.storedApks[0].size, PAYLOAD.length);
  assert.equal(result.storedApks[0].createdAt, NOW);
  assert.equal(result.storedApks[0].expiresAt, NOW + APK_MAX_TTL_SECONDS);
  assert.equal(result.storedApks[1].expiresAt,
    NOW - 3600 + APK_MAX_TTL_SECONDS);
  for (const apk of result.storedApks) {
    assert.equal('token' in apk, false);
    assert.equal('sha256' in apk, false);
  }
  assert.deepEqual(await listStoredApks({root: join(root, 'no-existe')}),
    {storedApks: [], storedApkCount: 0, storedApkTotalBytes: 0});
});

test('metadata that does not match the file is 404', async (t) => {
  const root = await fixture(t, {size: PAYLOAD.length + 1});
  const response = await apkDownloadResponse(request(), TOKEN, {root, nowSeconds: NOW});
  assert.equal(response.status, 404);
});

test('single range requests resume the download', async (t) => {
  const root = await fixture(t);
  const response = await apkDownloadResponse(
    request({headers: {range: 'bytes=5-9'}}), TOKEN, {root, nowSeconds: NOW});
  assert.equal(response.status, 206);
  assert.equal(response.headers.get('content-range'),
    `bytes 5-9/${PAYLOAD.length}`);
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), PAYLOAD.subarray(5, 10));

  const suffix = await apkDownloadResponse(
    request({headers: {range: 'bytes=-4'}}), TOKEN, {root, nowSeconds: NOW});
  assert.equal(suffix.status, 206);
  assert.deepEqual(Buffer.from(await suffix.arrayBuffer()), PAYLOAD.subarray(-4));

  const invalid = await apkDownloadResponse(
    request({headers: {range: `bytes=${PAYLOAD.length + 5}-`}}),
    TOKEN, {root, nowSeconds: NOW});
  assert.equal(invalid.status, 416);
});

test('HEAD returns headers without a body', async (t) => {
  const root = await fixture(t);
  const response = await apkDownloadResponse(
    request({method: 'HEAD'}), TOKEN, {root, nowSeconds: NOW});
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-length'), String(PAYLOAD.length));
  assert.equal(await response.text(), '');
});

test('parseRange rejects multi-range and garbage', () => {
  assert.equal(parseRange('bytes=0-1,3-4', 10), 'invalid');
  assert.equal(parseRange('items=0-1', 10), 'invalid');
  assert.equal(parseRange(null, 10), null);
  assert.deepEqual(parseRange('bytes=0-', 10), {start: 0, end: 9});
});
