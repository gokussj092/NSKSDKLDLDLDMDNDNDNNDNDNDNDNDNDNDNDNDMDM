# ANALYSIS — Ac Tunnel Pro (xyz.actunnel.pro, versionCode 16)

- App: **Ac Tunnel Pro** (`xyz.actunnel.pro`), version **1.6**
  (versionCode 16, minSdk 23, targetSdk 36).
- Family: RENZ (`renz.javacodez.vpn.activities.AcTunnelProMain`).
- Observed: 2026-12-18 (live verification same day).
- Source: owner-supplied APKS `Ac_Tunnel_Pro_1.6_16_3oq2.apks`
  (48.754.565 B, SHA-256 `8527c563…ba88`; base + arm64/es/xhdpi
  splits; base.apk SHA-256 `05e3d310…a1f`).
- Status: **VERIFIED** (per-route status in RESULTS.md).

## Distinct from AC TUNNEL VPN

`com.boss.actunnelvpn` (card `ac-tunnel-vpn`) is a different app:
different package, name, icon and catalog endpoint, and its live
catalog answers HTTP 404 (not integrated as live; Pedro still needs
to send its phone catalog via channel for that app). Ac Tunnel Pro
shares the native crypto material byte-for-byte (seed/salt/IV in
`libovpn3.so` arm64 at 0x206628/0x206608/0x206648) and the bundled
seed `res/aa/e.js`, which is why the same three RENZ modes open it.
No card, supplied entry, icon or decoder for `xyz.actunnel.pro`
existed in CAT 148 (tree of 8.931 entries searched): this is a new
app, not a repeat. Do not repeat until a build newer than 1.6/16.

## Method

- Strings are LSParanoid-obfuscated (`defpackage.xp.a(long)`,
  1.484 call sites in `renz.*`, 1.371 unique, 0 decode errors);
  deobfuscation recovered the fixed catalog GET URL, the
  `actunnelpro://` share prefix and the `.js`/`.rj` import rule
  ("File name must end with .js or .rj").
- Catalog: OkHttp GET, no auth/headers. Live twice on 2026-12-18:
  HTTP 200, 998.956 B, SHA-256 `b44bb2cd…eeb8a`, Version 23.85,
  18 servers / 1.241 networks. No Play Integrity/AppCheck gate:
  the anonymous request answers complete, so the catalog does not
  need to be downloaded by Pedro and sent via channel.
- Crypto (RenzUtils 3 modes, constants in libovpn3.so .rodata;
  values live only in the operational scripts, never here):
  mode 0 Base64 → AES-128-CBC(SHA-256(seed)[:16], fixed IV) →
  XXTEA (delta 0x7a56d3e1) → byte−2; mode 1 Base64 →
  Threefish-256 (tweak (block, 0), HKDF-SHA256 key) → AES-128-CBC
  (HKDF 16 B key); mode 2 Base64 → XXTEA (PBKDF2-HMAC-SHA256
  100.000) → IV + AES-256-CBC.
- Generic recursive field scan (no whitelist): live 6.211/6.211
  fields open, 0 sealed (including `Tags`, which a name whitelist
  missed); bundled seed 12/12, 0 sealed. Plain lookalikes
  (hex-64 PubKey, UUID, short tokens) stay intact; a sealed field
  would stay encoded and be reported in `decryptionStatus`.
- Result JSON is data only: the document carries
  Version/Servers/Networks/Username/Password/Notes, no download
  APIs or ad IDs, nothing dropped.

## Routes

- Text `actunnelpro://`: clipboard "Share Config" profile
  (isSetExpiry/Expiry/isPinEnabled/NetworkPinCode), paste import,
  no intent-filter. Synthetic verified; real link missing.
- File `.js`/`.rj`: catalog-update import by file picker; generic
  suffixes, no registrable own suffix, so no file-formats entry.
  Synthetic verified; real file missing.
- Cloud: no reference scheme to connect; Firebase is messaging.

## HMAC audit

Catalog/file integrity rests on AES PKCS#7 padding and the XXTEA
length word, not an HMAC. No HMAC was traced to connection
authentication; VPN transport was not researched. No secret,
token or credential is recorded in this dossier.
