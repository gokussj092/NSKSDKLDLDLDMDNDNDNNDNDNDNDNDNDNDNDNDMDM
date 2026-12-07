# RESULTS — Amber V2Ray 1.8.0-autoupdate (`v2ray.noel120.dpdns.org`, code 28)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Files `.amberv2ray` (locked JSON, AES-256-GCM) | **VERIFIED_REAL** | 2/2 real files decrypt, GCM tags verify (VLESS sts.amberss.site:443, 3-day trial) |
| Files `.amberv2ray` (plain export) | **VERIFIED** | Accepted as-is by `decode()`; covered by synthetic test |
| Tampered `.amberv2ray` | **VERIFIED** | GCM tag failure -> `AUTH_FAILED` (exit 3); synthetic test |
| Live catalog (`config.json`, repo `noelrubio143/ambernew`) | **NOT VERIFIED — NOT REGISTERED** | raw.githubusercontent.com 404 + GitHub API 403 on 2026-12-06; repo looks private |
| Text `amberv2ray://` | **VERIFIED_ABSENT** | No such scheme; app imports only vless:// / vmess:// / trojan:// + `.amberv2ray` |
| Icon | **VERIFIED** | `amber-v2ray.png`, 192x192 RGBA, SHA-256 6f4c35b50a36f5b3fad507d8f50adf08654546a290a711eb0cc605009eef2391, from APK mipmap xxxhdpi |
| `.sks` file format | **VERIFIED_ABSENT** | No `.sks` format in Amber V2Ray |
| VPN login / connection | **PENDING** | Only files were decoded; no login attempted |

## Real samples (hashes only — files contain real credentials, never committed)

| File | Bytes | SHA-256 |
|---|---|---|
| `stsnoloadl_amber3days_0_dc84.amberv2ray` | 1075 | `daa1cc1095bf3f298c7886f4ef2ff31c508652338b3df0687e069e428d141541` |
| `trial_amber3days_5_r55p.amberv2ray` | 1129 | `8ae0a0001846c532ee61aa1902dd62c31745a1f86289c626d9010a473a8584e7` |
| `AMBERV2RAY_18_7xeg.apk` | 79 MB | `ce42155ae021c4c85c68ed568316b3cc7c93a2a1a045914be72d6a4ebdeda646` |

Decrypted profiles (local verification only): `stsnoloadl_amber3days`
and `trial_amber3days`, VLESS `sts.amberss.site:443`, `security=tls`,
`network=ws`, `path=/vless`, `hostHeader=ph2.amberss.site`,
`fingerprint=chrome`, `alpn=h2,http/1.1`, `allowInsecure=false`,
`mux=false`, `active=true`. Full JSON in the lote-31 work notes
(`~/workspace/batch31-ehi-amber-custom/amberv2ray/amberv2ray_result.json`),
never in the repo.

## Tests run (2026-12-07, overlay, venv Python 3.12.3)

- `tests/test_amber_v2ray.py`: **5 passed** (round-trip locked,
  plain export accepted, tampered rejected, garbage rejected,
  wrong-shape JSON rejected).
- E2E real through the worker (`engine.decode_file("amberv2ray", …)`):
  **2/2 success**, profiles as above.
- `py_compile` on the new decoder + test: OK.
- Full suites: see the CAT 108 delivery report (baseline vs final,
  Python + Node, zero new failures).

## Known limits

- Live catalog unverified (repo 404/403); no broker/bridge/card.
- Static app key lives in `file_decoder.py` (repo pattern); Pedro's
  decision if he wants it hosted elsewhere (see ANALYSIS §1/§6).
- Real files contain real credentials and are NOT included in this
  dossier or in the repo.
