# ANALYSIS — MORE TUNNEL VPN (com.more.tunnel.vpn, versionCode 21)

- App: **MORE TUNNEL VPN** (`com.more.tunnel.vpn`), version **2.1**
  (versionCode 21, minSdk 24, targetSdk 36), familia RENZ
  (`renz.javacodez.vpn.activities.MORETUNNELVPNMain`).
- Base CAT 149 `e1bce9f1` (193 apps / 340 formatos / 117 supplied /
  128 texto): no card/supplied/icon/decoder existed; **new app**.
  Do not repeat until a build newer than 2.1/21.
- Strings LSParanoid (`defpackage.ro.a(long)`): deobfuscation
  recovered the catalog URL, `moretunnelvpn://` prefix and the
  `.js`/`.rj` import rule. The catalog GET is Volley StringRequest
  to robiulbhi.xyz (fixed URL in supplied/decoder), gated in-app by
  the Play RSA resource presence; a second robiulbhi URL is reward
  config `{enabled,reward,duration}`, not the catalog.
- Live twice 2026-12-18: HTTP 200, 71.064 B byte-identical
  (SHA-256 `e6075ca6…11f4`), **Version 16.70, 6 servers / 88
  networks, 464/464 fields, 0 sealed**. Bundled seed `res/ae/e.js`
  Version 1.0, 1/1, 10/10, 0 sealed.
- Crypto: RENZ 3 modes, own constants (salt @0x206390, seed
  @0x2063b0, IV @0x2063d0 in libovpn3.so arm64; values only in the
  operational scripts). Two differences vs Ac Tunnel Pro verified
  in the binary and against seed+live: mode 0 has **no byte shift**
  (AcPro subtracts 2) and mode 1 Threefish tweak is
  **(block, block*0xc0)** (AcPro (block, 0); decryptSpecial adds
  0xc0 to the second tweak word per block).
- No Play Integrity/AppCheck gate on the catalog route (pairip
  licensecheck present, anonymous GET answers complete): Pedro
  does not need to send the catalog via channel.
- Result JSON data only; no download APIs or ad IDs in the
  document, nothing dropped.
- Text `moretunnelvpn://` synthetic, real link missing; file
  `.js`/`.rj` synthetic, no registrable suffix, real file missing;
  no cloud route.
