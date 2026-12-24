import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

// Regression (2026-12-24): downloadSingaporePlus was nested inside
// downloadKaysFull, so the enabled Singapore card failed in
// production with ReferenceError before any network request.
test("Singapore downloader is a top-level function",()=>{
  const source=readFileSync(new URL("../lib/server-vpn-provider.mjs",import.meta.url),"utf8");
  assert.match(source,/^async function singaporeRpc\(/m);
  assert.match(source,/^async function downloadSingaporePlus\(\)\{/m);
  assert.match(source,/^async function downloadKaysFull\(\)\{/m);
  assert.ok(source.indexOf("async function downloadSingaporePlus()")<
    source.indexOf("async function downloadKaysFull()"));
});
