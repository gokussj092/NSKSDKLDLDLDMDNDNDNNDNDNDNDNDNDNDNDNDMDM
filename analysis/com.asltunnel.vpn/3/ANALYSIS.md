# ANALYSIS — ASL TUNNEL VPN 3.0 (`com.asltunnel.vpn`, versionCode 3)

Revalidation: 2026-12-18, against remote CAT 143 (head `17d3792d`,
183 apps / 329 formats / 107 supplied). Status: catalog
VERIFIED_REAL (live), file VERIFIED_SYNTHETIC, text generic,
`asl://` cloud PENDING (not registered).

## Identity / repetition

- Received `ASL_TUNNEL_VPN_3.0_17_47oh.apks`, 49,672,320 B,
  SHA-256 `8da124a383aa7dd136b9b5b82d9fe58e3c8c4241c40e36196386c181a48d3360`
  (base + splits arm64/es/xhdpi). Binary manifest: package
  `com.asltunnel.vpn`, versionName 3.0, **versionCode 3**,
  minSdk 23, targetSdk 36. Base APK SHA-256
  `cac0fc031610ec876d48fc367f8098a489ae6607f80dab06f07bb3b40e1709fe`.
- **REPETITION, not a new app and not an update**: same build as the
  2026-11-27 integration (same versionCode, same .apks size
  49,672,320 B recorded in the previous expediente). Card
  `asl-tunnel`, `.asl` format and icon route already exist in
  CAT 143; counts do not change. Do not repeat until a really newer
  build.

## Defects found on revalidation (fixed in this staging)

1. **Native key wrong form.** The old decoder used the 32 ASCII
   characters `0123456789abcdef1032547698badcfe` as the NoobCrypt
   key. The bytes at `libwg-pro.so` .rodata `0x185223` in this APK
   are the hex-decoded 32 bytes
   `0123456789abcdef1032547698badcfe554433221100aabbccddeeff99887766`
   (verified by direct byte search; the ASCII form does not occur).
   The old synthetic round-trip sealed and opened with the same
   wrong key, masking it: a real exported `.asl` would not open.
2. **Catalog whitelist + download APIs in result.** The old decoder
   decrypted only whitelisted fields and left
   `DefUpdateURL`/`updater`/`cardLink` and the five ad-unit IDs in
   the JSON. Now: generic recursive scan, data-only result, sealed
   fields reported in `decryptionStatus`.
3. **Icon was a JEZ PROXY leftover.** The repo `asl-tunnel.png` came
   from the launcher mipmap (`ic_launcher.png` = JEZ PROXY artwork).
   The ASL artwork is `res/drawable/icon.png` (512×512), now used
   byte-identical.

## Catalog (live)

- Plain GET, no app headers, no auth:
  `https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Alt`.
  Fetched twice 2026-12-18: HTTP 200, 464,408 B, identical SHA-256
  `8c4ed65aef6f75191d650f78b7a4dbe4e49d88dc972d7129a4b5be281dea449f`.
- Outer: Base64 → XXTEA-custom (delta `0x9A7393B4`, key = first
  16 bytes of UTF-8(33 × U+3164), LE words, trailing length word)
  → JSON.
- Fields: E = AES-256-CFB128 (top level + Servers incl. nested
  V2ray/SlowDNS/UDP; key SHA-256 of 83-char space/apostrophe/dot
  literal, fixed IV `4e6a2c81…f2479`); F = AES-256-CBC/PKCS7
  (Tweaks; key hex(MD5 of 63-char space/dot literal) ASCII, fixed
  IV `3c7f1a9d…f1362`). Generic recursive scan tries F (padding
  authenticates) then E (UTF-8 printable; Unicode Cf allowed — the
  live `Message` contains U+200B and is real text).
- Live: Version **20.14**, **35 servers** (all NoobLevel 0;
  protocols 0×11, 4×10, 1×6, 3×4, 2×4), **293 tweaks** (125 with
  Payload), **3,929/3,929 field envelopes open, 0 sealed** (707
  unique envelopes; 293 plain `NOOB_DEV` Flag strings remain).
- Seed `res/raw/noobdev.js`: Version 1.0.1, 1 server / 1 tweak,
  27/27 envelopes open, 0 sealed.
- Result JSON drops `DefUpdateURL`, `updater`, `cardLink`,
  `Banner_ID`, `AppOpenAd`, `Interstitial_ID`, `RewardAd_ID`,
  `RewardInter_ID`; every other key preserved.

## File (`.asl`)

- Export (`ExportActivity.n`): inner profile fields sealed with
  `Xp1.m(0, …)` = NoobCrypt mode 0 AES-256-GCM
  (`Base64(nonce[12] || ct || tag[16])`, native key); embedded
  Server JSON Name/Flag/Info sealed with catalog cipher E
  (`ExportActivity.j`, `Lln.M`); final outer seal `Xp1.m(1, …)` =
  mode 1 `Base64(IV[16] || AES-256-CBC("ASL TUNNEL VPN" || JSON))`,
  random IV. `Xp1.m/k` are reflection wrappers over the native
  `Nbencrypt`/`Nbdecrypt`.
- Generic file scan: GCM (tag) → F/CBC (padding) → E/CFB
  (printable), every Base64-shaped string, sealed reported in
  `decryptionStatus`. Custom-server shape (CFB fields) opens by the
  same scan, no key whitelist.
- `isPassON`/`MyPass` is an app gate, not encryption: supplied
  password is verified against `MyPass`
  (`PASSWORD_REQUIRED`/`AUTH_FAILED`; engine stdin credentials,
  exit 3; format declares `credentialFields: ["password"]`).
- VERIFIED_SYNTHETIC only: deterministic round-trips sealed with
  the real method and correct key. **Real exported `.asl` missing.**
  Old expediente fixtures were sealed with the wrong ASCII key and
  were regenerated.

## Text / cloud

- `vmess://`, `vless://`, `trojan://`, `ss://`: standard v2rayNG
  imports, handled generically. No own offline text scheme.
- `asl://<20 chars>`: cloud-export link; `ExportActivity.l`
  generates the 20-char id. Resolution endpoint never identified,
  no real link sample: **not registered, not connected**. Pending a
  real `asl://` link.
- `.ovpn`: standard OpenVPN profile, not registered.

## HMAC audit

No HMAC observed in the catalog envelope (XXTEA + AES/CFB + AES/CBC,
no MAC), the `.asl` outer layer (AES-CBC, no MAC) or text imports.
Inner `.asl` fields use AES-GCM, whose tag authenticates those
fields only. No evidence any HMAC/GCM tag authenticates a VPN
connection; no live login or connection was attempted. Scope:
catalog/file code paths reviewed in this APK.
