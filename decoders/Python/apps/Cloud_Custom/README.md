# Cloud Custom 2.0.0

`org.cloudcustom.com`, versionCode 2. Distinct from Custom
(`xyz.arjienx.custom`, `.cst`) and HTTP Custom.

- Catalog (CONNECTED): private GitHub repos `custom-codes1/public`
  (11 public configs) + `custom-codes1/servers` (10 servers),
  read with the operator token env
  `SPDECODE_CLOUD_CUSTOM_GITHUB_TOKEN`. Broker expands both
  directory listings; `Cloud_Custom.py:decode_catalog` opens every
  TCC blob (generic recursive scan). Live verified 2026-12-18:
  16/16 entries, 840 leaf fields, 0 sealed.
- File `.cld`: Base64 TCC3 AES-256-GCM (bound to the official
  certificate hash, optional password-sealed inner part). TCC2 and
  legacy CBC also read. Synthetic verified; real exported `.cld`
  still missing. Live public-config payloads are real `.cld`
  bodies and decode complete.
- Text `cld.`: offline gzip share code, registered.
- Cloud IDs (`gh-…`, `dp-…`, jsonblob): exist in the app, not
  connected — needs a gateway resolver + a real ID sample.
- No Play Integrity API in the APK (pairip + local anti-tamper
  only); the catalog gate is the GitHub token, not integrity.

Stdlib only. Self-test: `python3 Cloud_Custom.py --self-test`.
