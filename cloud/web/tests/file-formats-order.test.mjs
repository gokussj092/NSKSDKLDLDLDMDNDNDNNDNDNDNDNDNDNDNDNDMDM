import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {validatePublicFormats,compareFormatSuffix} from '../lib/file-format-catalog.mjs';

// CAT 125 guard: CAT 117 inserted the "onessh" suffix out of order in
// content/file-formats.json; validatePublicFormats threw
// FORMATS_ORDER_INVALID inside catalog() and BOTH catalog routes returned
// 503 for every user until CAT 124 reordered it. Runtime now self-heals by
// sorting, and this test fails CI if the shipped file is ever out of order
// again, so the mistake is caught before deploy instead of by users.
const shipped=JSON.parse(readFileSync(new URL('../content/file-formats.json',import.meta.url),'utf8'));

test('shipped file-formats.json is in canonical order (length desc, alphabetical)',()=>{
  const suffixes=shipped.formats.map(f=>f.suffix);
  const canonical=[...shipped.formats].sort(compareFormatSuffix).map(f=>f.suffix);
  assert.deepEqual(suffixes,canonical,
    'file-formats.json out of order: sort formats by suffix length desc, then alphabetically');
  assert.equal(new Set(suffixes).size,suffixes.length,'duplicate suffix in file-formats.json');
});

test('shipped file-formats.json validates and stays canonical',()=>{
  const list=validatePublicFormats(shipped);
  assert.equal(list.length,shipped.formats.length);
  assert.deepEqual(list.map(f=>f.suffix),shipped.formats.map(f=>f.suffix));
});

test('out-of-order input self-heals instead of throwing FORMATS_ORDER_INVALID',()=>{
  const shuffled={...shipped,formats:[...shipped.formats].reverse()};
  const list=validatePublicFormats(shuffled);
  assert.deepEqual(list.map(f=>f.suffix),shipped.formats.map(f=>f.suffix));
});
