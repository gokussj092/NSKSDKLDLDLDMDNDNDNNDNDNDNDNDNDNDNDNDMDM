# RESULTS — HTTP Injector 7.0.0 beta (`com.evozi.injector`, code 248)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Files `.ehi` v1–v6 (old decoder) | **VERIFIED (regression)** | `engine.decode_file("ehi", EFvcmv34.ehi)` → `success` before and after CAT 108; decoder untouched |
| Files `.ehi` v2 7.0.0 (native Unicorn script) | **VERIFIED (reference only)** | 3/3 real files via `ehi7_4_ifr1.py` (Unicorn 2.1.4 + libevozi.so), 132 fields total, ~0.3 s/file |
| Files `.ehi` v2 7.0.0 (server, pure Python) | **VERIFIED** | Pure-Python route (`decoders/Python/httpinjector_v2.py`, stdlib only): outer byte-identical 3/3, shell byte-identical 3/3, profiles 39+41+52 = 132/132 fields, 0 diffs vs lote-31 result; `engine.decode_file("ehi", …)` → `success` 3/3; ~0.06–0.09 s/file |
| Field layer v2 (0x32A08) in pure Python | **VERIFIED_REAL (component)** | Old `_decrypt_xor_layer` matches native 12/12 encrypted fields, 0 mismatches |
| Live catalog | **PENDING** | No live catalog investigated in this delivery; nothing registered |
| Text scheme | **PENDING** | No HTTP Injector text scheme investigated here |
| Icon (7.0.0 beta) | **REUSED / NOT NEEDED** | No catalog card for HTTP Injector; no new icon shipped. (Repo has no `http-injector.png` in `server-vpn-icons/`; none invented.) |
| `.ehil` (Lite) | **OUT OF SCOPE (hard block)** | Distinct app; running decoders on the real `.ehil` sample is PROHIBITED |

## Real samples (hashes only — files contain test credentials, never committed)

| File | Bytes | SHA-256 |
|---|---|---|
| `5_3_a734.ehi` | 1804 | `e9f6412d70c6f319b24a246e91177b58ea0a63ff5097fcaf817b29de8ddb0891` |
| `BILOLA_injector_1_fipb.ehi` | 2196 | `f4da54e17b9033b709ff2d337e516cc7244ae61df5a3231a144d7db2cbf1a637` |
| `bilola_7_o14v.ehi` | 1668 | `b68edddbe5c482cb927d649d7821267128a15eb638e611a5b12caf9f72616848` |
| `EFvcmv34.ehi` (old, regression) | — | `df97962b7121aee9e6824ed64d0eab9c7253e81846ec02a48e497451b2f1c8c5` |

Decrypted profiles (local verification only): `5_3` (host
`nudvosshuwer`, 52 fields), `BILOLA_injector_1` (host
`cloud.koom.pp.ua`, 41 fields), `bilola_7` (host `bilola`, 39
fields). Full JSON in the lote-31 work notes
(`~/workspace/batch31-ehi-amber-custom/ehi/HTTPInjector_7.0.0_beta_result.json`),
never in the repo.

## Experiments run (2026-12-07, venv Python 3.12.3)

- Native pipeline (Unicorn): 3/3 files, outer JSON + shell + fields,
  ~0.30–0.37 s/file.
- Pure-Python field match: bilola 5/5, BILOLA 7/7, 0 mismatches;
  plaintext fields correctly kept as-is (`None` → keep).
- Outer negative: payload 1628 B (not %16); L1 AES-CBC fails on
  all 6 IVs; disassembly of `0x3DB30` (212 insns) identifies KDF /
  32-byte tag / two decrypt stages / decompress (2 MB cap).
- Shell negative: `configData` fails `_decrypt_xor_layer` with 4
  candidate keys; std/urlsafe b64 gives implausible Argon2 params;
  shell BL trace shows 8 callees, never the field primitives.
- Regression: old `.ehi` still `success` via the worker after the
  change — the old decoder path was NOT touched (dispatch by
  header version; v2 branch returns `None` on any failure).
- Pure-Python v2 (2026-12-07): outer 33 checks OK (KDF struct,
  stage 1, stage 2, XXTEA, inflate, all byte-identical vs fresh
  oracle output); shell end-to-end byte-identical 3/3 with
  per-stage verification; merged module end-to-end 3/3, 132/132
  fields, 0 diffs; tampered tag/ct, bad key_id, short payload all
  raise; synthetic fixture round-trips via `run()` and exercises
  the custom-inflate stored branch. Evidence:
  `~/workspace/batch31-integration/v2-native-re/` (outer/,
  shell/, merged/ with NOTAS.md and verify scripts).

## Known limits / open decision for Pedro

- v2 is VERIFIED in pure Python; no embed decision remains. The
  embed route (Unicorn + proprietary `libevozi.so`) was BLOCKED
  2026-12-06 ~21:21 and is not used.
- Unverified branches (fail closed, never silent): lockModes
  "expiry" time check, "anti_root", chunk_count != 0 route,
  stored/fixed inflate branches (stored exercised only by the
  synthetic fixture).
- The 2 one-char plaintext fields in `5_3` are kept as-is by the
  per-field try/except in the shared field loop (same behavior as
  the lote-31 reference run).
