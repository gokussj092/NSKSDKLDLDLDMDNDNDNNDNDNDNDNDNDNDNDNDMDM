# RESULTS — 1FTunnel 0.7.18 (`com.oneftunnel.app`, code 144)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| `.1ftnl` CFG1 v7 (VMESS + SlowDNS) | **VERIFIED_REAL** | Real sample decodes complete and authenticated with the patched decoder; payloadVersion 7, VMESS type, SlowDNS present, GCM authenticated; matches `result.json` on payloadVersion/name/xray/slowDns/authenticated |
| `.1ftnl` CFG1 v8 (XRAY_HEADERS) | **VERIFIED_SYNTHETIC** | Synthetic self-test vectors only; no real v8 sample exists. Writer bytecode assigns v8 when inject.mode == XRAY_HEADERS |
| `.1ftnl` / textos CFG1 v1–v6 | **VERIFIED_REAL** | v1–v6 path byte-identical to remote head; 15/15 repo golden vectors decode exactly through the patched codec; self-test covers v1 SSH round-trip, v3, v6 SlowDNS |
| Enlaces `1FTnl.` / `1FT1.` / `locked-v2` / `locked` / `1FTlb.` | **VERIFIED_REAL** | Unchanged prefixes; exercised by golden-vector prefix loop and self-test (locked-v2 ± password, LB, backup JSON, plain JSON link) |
| Catálogo en vivo | **VERIFIED_ABSENT** | No catalog endpoint in the app |
| v9 / archivos alterados | **REJECTED (fail-closed)** | Self-test: altered 1FT1 → AUTH_FAILED; tampered vectors fail closed; v9 outside range(1,9) |

## Tests run (2026-11-30, venv `~/workspace/http-custom-update/venv/bin/python`, Python 3.12.3, pycryptodome 4.4.0)

- `1FTunnel.py --self-test` (patched): **14/14 OK, TODO OK**
  (v6 SlowDNS, lockMode v6, **v7 SlowDNS**, **v8 XRAY_HEADERS**,
  v3 sin SlowDNS, locked-v2 con/sin/mala contraseña, locked v1,
  LB, backup JSON, enlace JSON, 1FT1 alterado → AUTH_FAILED,
  texto inválido → INVALID_FORMAT).
- Real sample with the patched script:
  **payloadVersion 7, VMESS, SlowDNS present, authenticated True** —
  matches `batch22-work/1ftunnel/result.json` on
  payloadVersion/name/xray/slowDns/authenticated.
- Repo golden vectors (`tests/golden/oneftunnel_vectors.json`,
  fetched at remote head `c947a697`): **15/15 decode EXACTLY**
  through the patched `codec.py` (wire + text forms), covering
  envelopes v1/v2/v3 × CFG1 v1–v5, including v1 SSH.
- `py_compile` on every patched `.py` file: **OK**. No
  `__pycache__` left under the paths owned by this patch.

## Golden vectors v7/v8 — NOT added (deliberate, see follow-up)

The two synthetic v7/v8 entries were built in the exact existing
shape (`label`/`wire`/`password`/`expected`, labels `v3-cfg7` /
`v3-cfg8`, envelope v3) and decode exactly through the patched
codec — the format fits. They were **not** added to
`tests/golden/oneftunnel_vectors.json` because adding them is not
data-only:

1. `tests/test_oneftunnel.py`,
   `test_complete_jdk_vectors_all_container_payload_versions_and_import_prefixes`,
   asserts `len(VECTORS) == 15`. Appending 2 entries makes it 17,
   so the test file itself would need a code change (15 → 17).
2. `test_jdk_regenerates_all_complete_reference_documents` asserts
   the JDK oracle's stdout equals `VECTORS` exactly. The Java
   oracle (`tests/golden/oneftunnel_oracle.java`) only emits the
   15 v1–v5 entries; extending it is a code change to another file.

Per the follow-up instruction ("if the test needs code changes,
SKIP it"), the addition is skipped. The script's own self-test
already covers v7/v8. The generated entries are kept out of the
patch (scratch only, `/tmp/oneftunnel_v7v8_entries.json`) so a
later change can add them together with the test + oracle updates.

## Known limits

- No real v8 sample; no live phone test of v7/v8 acceptance by
  the native reader.
- The 129 v1–v6 lockMode-2 fixtures could not be re-run (password
  not stored).
- Verification ran with pycryptodome 4.4.0; the app
  `requirements.txt` pins `>=3.20,<4` and the worker pin is
  3.23.0. The AES-GCM calls used are API-stable across both, but
  the coordinator should run the worker suite against 3.23.0.
- The `REPORTE.md` suggestion to bump `decoders.json` was NOT
  applied (forbidden by the skill; `decoders.json` stays unchanged).
