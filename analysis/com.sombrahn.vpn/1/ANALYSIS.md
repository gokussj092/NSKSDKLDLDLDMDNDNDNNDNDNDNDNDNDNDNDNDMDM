# SombraHN VPN 1.0.0 (1) — CAT 170 same tanda, pending, not deployed

Package `com.sombrahn.vpn`, new supplied FILE_ONLY integration.
Custom-config client: no live server catalog and no cloud config
service (only public-IP/speed-test utility endpoints), so no card.
Counts: apps/cards 232, formats 359->360 (.shn), supplied 158->159,
text 162, CATALOG_VERSION stays 170. CAT 170 is pending: not deployed.

## Routes

- File `.shn` complete synthetic, 0 sealed, real sample missing:
  SNX2 invisible-alphabet AES-256-GCM (tag verified) over the full
  JSON envelope, with optional file-password and/or device-HWID
  gates (credentialFields password+hwid); legacy invisible
  AES-256-CBC container (SSH/SSL/UDP/HTTP/DNSTT/V2RAY/CUSTOM) also
  complete. Every decrypted field is kept.
- Text: clipboard import is the same invisible payload with no
  scheme, so no text prefix is registered. vmess/vless/trojan/ss/
  hysteria links are generic.
- Live/cloud: none. No server list to download, nothing sealed.

## Security forensic

Verdict: DOUBTFUL. Minimal permissions (internet, network state,
foreground service, notifications, wake lock, battery-optimization
exemption; no location/contacts/camera/mic/SMS/ad ID), but the
build is debuggable, requests Shizuku privileged API access, and
the .shn secret is embedded in the app, so the file lock is
obfuscation-grade against anyone with the APK. Nobody pays for
this analysis, no other app is recommended, and each user decides
whether to keep using it.

Signed: Ghost Developer (@GhostDeve) / SP-DECODE

## Integration

- Decoder `decoders/Python/apps/SombraHN_VPN/sombrahn_vpn.py`
  (selftest: SNX2 plain/password/HWID/both + legacy CBC, 0 sealed),
  icon, supplied entry FILE_ONLY, `.shn` file format, engine route
  with password+hwid credentials.
- Count assertions updated (supplied 159, formats 360).
- Untouched: switches.json, C0_FORMAT_MATRIX.csv, decoders.json, android/.
