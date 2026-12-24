# Forensics — 1FTunnel 0.7.26/152

Verdict: DOUBTFUL only because of the seal design. Nobody pays for this
verdict, no alternative is recommended, the user chooses.
— Ghost Developer (@GhostDeve) / SP-DECODE

- Permissions minimal for a VPN (INTERNET, network state, FGS special-use,
  notifications, wake lock, battery-opt exemption, CAMERA for QR,
  WRITE_EXTERNAL_STORAGE maxSdk 28). No location/contacts/phone/SMS/mic/
  installed-apps/ad-ID.
- No trackers/ads/FCM found in DEX.
- Destinations: the config's own VPN server; api.ipify.org (sees real IP
  when checked); seal API host from the config (receives credentials at
  registration by design, attestation chain at unlock); LAN share gateway
  when enabled. allowBackup=false.
- Encryption: AES-256-GCM + HKDF-SHA256 envelopes, PBKDF2-HmacSHA1
  locked-v2, RSA-OAEP device key for seal.
