# Cloud Custom 2.0.0 — analysis

Package `org.cloudcustom.com`, versionName 2.0.0, versionCode 2
(minSdk 32, targetSdk 37). APKS SHA-256
`d116585579c8f186729feb2bb8864aeb904e65fc8f113d970c79013a7acd310b`
(base + arm64/es/xhdpi splits). New app: no card, supplied entry,
icon, decoder or `.cld` route in CAT 145 (head `f3f869d6`,
184 apps / 329 formats / 108 supplied). Distinct from Custom
(`xyz.arjienx.custom`, `.cst`/CST1, CAT 131) and HTTP Custom.

## Routes

- Catalog CONNECTED: private GitHub repos
  `custom-codes1/public` (user public configs) and
  `custom-codes1/servers` (operator servers), listed via
  `api.github.com/.../contents/config?ref=main` with the app token
  (anonymous: 404 / rate-limit). Broker expands both listings
  with operator env `SPDECODE_CLOUD_CUSTOM_GITHUB_TOKEN`, fetching
  only validated `.json` names from the same fixed repos.
  Live 2026-12-18: 11 public configs + 5 server files
  (10 servers), 16/16 entries complete, 840 leaf fields,
  0 sealed, no download URLs or token in the result.
- File `.cld`: Base64 TCC3 AES-256-GCM (flags password/bound/
  link-key, PBKDF2-HMAC-SHA256, HKDF, AAD=header; secret from
  XOR-unmasked APK tables + official cert SHA-256 when bound).
  Password exports seal non-public fields in an inner TCC3.
  TCC2 + legacy AES-CBC read as in the app. Synthetic verified;
  live public payloads are real `.cld` bodies and open complete.
  Real exported `.cld` sample still missing.
- Text `cld.`: Base64url(gzip(cld-cloud envelope)) offline code,
  registered, synthetic verified.
- Cloud IDs `gh-<uuid>` / `dp-<id>` / bare jsonblob id
  (optional `.<link key>`): exist in the app, NOT connected —
  needs a gateway resolver and a real ID sample; burn/import-limit
  semantics must be decided first. No route promised.
- Play Integrity: NO Play Integrity API in the APK. Pairip
  license check + local anti-tamper (debugger/frida/xposed,
  installer/signature) only. Catalog gate is the GitHub token,
  not integrity — nothing for Pedro to download/send via channel
  for this app; the catalog was obtained and verified here.
  Operator action instead: set the token env on the server
  (value from the APK, never in git) or the card stays
  REMOTE_NOT_CONFIGURED.

Counts: apps 184→185, formats 329→330 (`.cld`), supplied
108→109, text 120→121 (`cld.`).
