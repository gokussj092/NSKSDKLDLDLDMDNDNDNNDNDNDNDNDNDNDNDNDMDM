# MR VPN TUNNEL 1.0.597 (com.sshproxy.vpn) — CAT 173

- One entry for both ABIs (armv7 + arm64 APKs, same version/package).
- File .ml MVCP v3 AES-256-GCM: no-password complete with the fixed
  embedded key; creator-password PBKDF2-HMAC-SHA256 600000 (legacy
  210000) with credentialFields password, PASSWORD_REQUIRED without it
  and AUTH_FAILED on a wrong one. Two real samples verified
  password-protected and expired (header only, no brute force).
  Expiry/rooted-block surfaced, not enforced.
- Text MRVPN://V2. ChaCha20-Poly1305 + ECDSA P-256, key bound to the
  signing cert + package: complete offline, synthetic verified, real
  text sample missing. Legacy MRVPN:// v1 key lives in Firestore
  v1_keys/current: not connected, honest partial.
- Cloud: none. Live catalog: none (manual/imported config app, update
  JSON only), so supplied FILE_ONLY, no card.
- Forensic: DOUBTFUL — READ_PHONE_STATE unnecessary, android_id-derived
  ownerId, AdMob/Firebase chat, cleartext traffic, allowBackup, forced
  update APK outside Play, no-password .ml fixed key is obfuscation,
  v1 depends on the developer Firestore. Nobody pays, no other app
  recommended, user chooses.
  Ghost Developer (@GhostDeve) / SP-DECODE.
