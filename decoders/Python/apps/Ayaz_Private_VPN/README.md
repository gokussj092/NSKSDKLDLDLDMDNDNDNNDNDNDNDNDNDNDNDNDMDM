# Ayaz Private VPN

- Package: `com.aistudio.ayazvpn.k7m2xp`, version `1.0.1026` (code 1026),
  label "Ayaz Private VPN", minSdk 24, targetSdk 35, debuggable build.
- New app for SP-DECODE (not in the CAT 164 catalog). FILE_ONLY, no card.
- File route: `.ayaz` and `.bagrani` (same `AYAZ_CFG_V1` container; the
  app also offers `.vpn` as an export extension, not registered because
  the suffix is generic). Decoder: `ayaz_private_vpn.py`, complete,
  0 sealed fields, no credentials needed.
- Text route: none of its own. It imports/exports standard
  `vless://`, `trojan://` and `ss://` links (QR/clipboard), already
  covered by the existing SP-DECODE text formats.
- Cloud route: none. No account, no config download link.
- Live catalog: none. No catalog endpoint in the APK; profiles are
  manual or imported `.ayaz` files, stored locally. Only network hosts
  besides the tunnel itself: Telegram links and NTP
  (`time.google.com`, `pool.ntp.org`, `time.cloudflare.com`) used to
  enforce profile expiry. No Play Integrity/AppCheck on any route.
- Protocols in a profile: Trojan/VLESS/Shadowsocks/SSH variants
  (13 `VpnProtocol` values), operator tags ALL/JAZZ/UFONE/ZONG,
  HTTP CONNECT proxy + payload template, DNS CSV.
- Real sample verified 2026-12-21: `telecel_unlimited_1.ayaz`,
  1 profile (TROJAN_TCP_TLS), 35 payload leaf fields, 0 sealed.
