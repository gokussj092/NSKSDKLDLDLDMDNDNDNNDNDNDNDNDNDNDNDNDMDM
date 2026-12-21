# LinkLayer VPN 3.12.3/code 96 — CAT 164 same tanda (2026-12-21, not deployed)

- Update of 3.11.2/93, not a new app; counts unchanged.
- Real sample .lnk (not .link) PROTECTED: AES-256-CFB128 with
  SHA256(user password) over the whole VER6 container; all fields
  sealed without the password. credentialFields [password].
- VER6 plain complete; generic bounded gob for new NativeConfig
  fields (V2RayXray). Synthetic round-trips pass.
- Live free.php unchanged v3.1- IPV6, 3 locations, 0 payloads,
  complete. No text scheme, no own cloud.
- Missing: sample password or unprotected VER6 export.
