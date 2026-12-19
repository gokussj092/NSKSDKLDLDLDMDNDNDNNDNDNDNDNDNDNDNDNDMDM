# ANALYSIS — com.v2raydns.app 2.3.0 / code 26

- APK SHA-256 c0ce2ae1...269f, single classes.dex (R8-obfuscated
  app code in o.*), arm64 libs libdnstt/libgojni/libhev-socks5.
  minSdk 24, targetSdk 34. Label "V2Ray DNS".
- File: VIEW/SEND intent `.*.vdns`, picker import, export under
  cache/vdns/. Envelope magic(4)||salt(16)||iv(12)||AES-256-GCM.
  VDN1: PBKDF2-HMAC-SHA256 100k with embedded obfuscated password,
  AAD=magic. VDN2: PBKDF2 150k, password hex(SHA-256(embedded
  obfuscated secret32 || SHA-256(signing cert) || package ||
  salt)), AAD=magic||salt. Plaintext JSON ServerProfile/list,
  all fields clear. Anti-tamper checks in the app do not seal the
  file format; no Play Integrity/AppCheck, no Keystore-bound key.
- Text: no own scheme/prefix. Cloud: none. Catalog: none; the
  only remote URL is the self-update manifest update.json
  (version/apkUrl/changelog), not servers; unreachable from the
  sandbox 2026-12-19. Local store v2ray_dns_profiles.enc is
  device-local, not a route.
- HMAC audit: PBKDF2-HMAC-SHA256 for file key derivation (above);
  GCM tag for file integrity; no HMAC catalog/transport/auth
  route exists. SlowDNS publicKey inside profiles is data, kept.
- State: VERIFIED (file VDN1 real sample complete, 0 sealed;
  VDN2 synthetic). FILE_ONLY, no card.
