# BOOST 3.7.11/code 100112 — analysis

New app, not previously in repo/account. Splits: base + arm64_v8a
(all native libs) + xhdpi. No Play Integrity/AppCheck classes in the
catalog path; libcore_security only verifies APK signature.

Routes:
- File: no own registrable format (OpenVPN library import only).
- Text: no config scheme; boost:// deeplink is login/restore.
- Cloud: no config-by-code route.
- Live: guest oath_login (device fingerprint mfp, RSA-1024 chunked)
  + V-* headers + AES-128-CBC session key/IV wrapped RSA-4096 in
  V-Encrypt-Key. Sources: POST /api/v4/node/list
  {protocol:-1,variant_key:1}, GET game/stream node lists.
  V-Run-Model "1" (emulator flag) makes guest fail 10059; omitted.
