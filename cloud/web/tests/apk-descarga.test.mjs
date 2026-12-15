import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';

import {apkDownloadResponse, parseRange} from '../lib/apk-descarga.mjs';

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
    expiresAt: NOW + 7 * 24 * 3600,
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
