# Amber V2Ray 1.8.0-autoupdate — `.amberv2ray` files (no live catalog)

- **App:** Amber V2Ray, package `v2ray.noel120.dpdns.org`, versionCode 28,
  versionName `1.8.0-autoupdate`, minSdk 21, targetSdk 35.
  APK analysed: `AMBERV2RAY_18_7xeg.apk` (79 MB, SHA-256
  `ce42155ae021c4c85c68ed568316b3cc7c93a2a1a045914be72d6a4ebdeda646`).
- **Format (locked file, JSON):**
  `{"amberv2ray_locked": 1, "iv": "<base64, 12 bytes>", "data": "<base64>"}`.
  AES-256-GCM, NoPadding. IV of 12 bytes (field `iv`, Base64);
  `data` = ciphertext || 16-byte GCM tag (the tag is verified on
  decrypt, so a tampered file surfaces as `AUTH_FAILED`).
  Key = SHA-256 of a fixed material string (static, compiled-in app
  secret — see `file_decoder.py` `KEY_MATERIAL` and the dossier;
  it is NOT connection authentication and NOT a per-user secret).
  Plaintext is JSON: `{"amberv2ray":1,"type":"xray","profile":{...,
  "locked":true}}`. Already-unlocked (plain) exports are accepted
  as-is. **VERIFIED_REAL 2026-12-06: 2/2 real files decrypt with
  correct GCM tags** — VLESS `sts.amberss.site:443`, 3-day trial
  profiles (`stsnoloadl_amber3days`, `trial_amber3days`).
- **Live catalog — NOT verified, not registered:** the app polls a
  remote `config.json` from the GitHub repo `noelrubio143/ambernew`
  (`TJ.java`: `raw.githubusercontent.com/.../HEAD/config.json` and
  the `api.github.com/repos/.../contents/config.json` API, plus
  `update.json` for auto-update). Checked live 2026-12-06:
  `raw.githubusercontent.com` returned 404 and the GitHub API 403 —
  the repo looks private or the file is not at that path. No
  verifiable server catalog could be obtained, so no broker entry,
  no bridge entry and no catalog card are registered. The app also
  uses the web panel `ambersshvpn.vercel.app` (user-status,
  panel-token, payment-status, submit-payment, restore-purchase,
  transactions) for accounts/payments, not as a server catalog.
  The app embeds a GitHub read token in `TJ.java`; it is NOT
  reproduced anywhere in this repo and was NOT used.
- **Text scheme — NONE:** there is no `amberv2ray://` scheme. The
  app imports text only as `vless://`, `vmess://` or `trojan://`
  links (handled by the generic decoders). No text handler is
  registered.
- **Icon:** `cloud/web/public/server-vpn-icons/amber-v2ray.png`
  (192x192 RGBA PNG, SHA-256
  `6f4c35b50a36f5b3fad507d8f50adf08654546a290a711eb0cc605009eef2391`),
  extracted from the APK's `mipmap/ic_launcher` xxxhdpi
  (`res/o-.png`, via `aapt2 dump resources`, resource
  `0x7f0c0000`). The app has no catalog card (file-only), but the
  icon is shipped with the file route as in other file-only
  integrations.
- **Decoders:** `file_decoder.py` (`.amberv2ray` worker adapter:
  `decode()`, `run(data) -> str`; `main()` CLI; exit 3 with
  `{"workerError": "AUTH_FAILED"}` on GCM tag failure).
  Requires pycryptodome (falls back to `cryptography` AESGCM).
- **Dossier:** `analysis/v2ray.noel120.dpdns.org/28/`.
