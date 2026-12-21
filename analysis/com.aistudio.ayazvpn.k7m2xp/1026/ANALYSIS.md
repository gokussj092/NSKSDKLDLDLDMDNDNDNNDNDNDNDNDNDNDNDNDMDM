# Ayaz Private VPN 1.0.1026 (code 1026) — analysis

- Package `com.aistudio.ayazvpn.k7m2xp`, label "Ayaz Private VPN",
  minSdk 24, targetSdk 35, compileSdk 36, debuggable=true.
- Kotlin/Compose app (`com.example.*`), Xray core (`libgojni.so`),
  hev-socks5-tunnel, own native relay (`libayaz_vpn_native.so`).
- Container logic: `com.example.data.AyazCryptoContainer`
  (classes5.dex), profile model `VpnProfile` (35 fields, 13 protocols,
  operator tags ALL/JAZZ/UFONE/ZONG), `UriParser` for standard
  vless/trojan/ss links, `SecureStorageRepo` for local storage.
- Export dialog (`ExportLockDialogKt`, classes4.dex) lets the user pick
  the file extension: `.ayaz`, `.bagrani` or `.vpn` — same container.
  Manifest VIEW filters accept those three extensions plus
  vless/trojan/ss schemes.
- No live catalog, no cloud config route, no account: no catalog URL in
  any app dex (only `https://t.me/...` links and NTP hosts for expiry).
  No Play Integrity/AppCheck. Profiles are manual/imported, local only.
- Container: see decoder docstring. Key point: export derives the
  AES-256-GCM key with PBKDF2-HMAC-SHA256(root secret + "::", salt,
  65536) — empty deviceId always — so `isLocked`, `lockedDeviceId` and
  `expiresAtEpochMs` are client-side checks (expiry enforced against
  NTP time), not cryptographic binding. Any .ayaz opens complete
  offline; the app itself refuses expired/device-locked profiles.
