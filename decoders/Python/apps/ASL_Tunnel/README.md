# ASL TUNNEL VPN — SP-DECODE server decoders

App: ASL TUNNEL VPN 3.0 (versionCode 3), package `com.asltunnel.vpn`.
NoobDev family (v2rayNG fork base). Dossier:
`analysis/com.asltunnel.vpn/3/`.

**Repetition revalidated 2026-12-18** against CAT 143 (head
`17d3792d`, 183 apps / 329 formats / 107 supplied): the received
`ASL_TUNNEL_VPN_3.0_17_47oh.apks` is the same build already
integrated (3.0/code 3, same .apks size as the 2026-11-27 sample).
No new card, format or supplied entry and no count change. This
refresh fixes two defects and brings the decoder to current rules:

1. **Native key fixed.** The old decoder stored the NoobCrypt key as
   the 32 ASCII characters `0123456789abcdef1032547698badcfe`; the
   bytes at `libwg-pro.so` .rodata `0x185223` are the hex-decoded
   32 bytes. The old synthetic round-trip sealed and opened with the
   same wrong key, so a real exported `.asl` would not have opened.
2. **Catalog result is data only.** The old whitelist decoder left
   `DefUpdateURL`/`updater`/`cardLink` and the five ad-unit IDs in
   the JSON. Now a generic recursive scan opens every field
   envelope (no whitelist, nothing dropped except download APIs/ad
   IDs) and any field that stays sealed is left encoded and
   reported in `decryptionStatus`.
3. **Icon corrected.** The previous `asl-tunnel.png` was a JEZ PROXY
   launcher-mipmap leftover; it is now `res/drawable/icon.png`
   (512×512 ASL artwork, byte-identical).

## Catalog (live, VERIFIED)

- Broker: plain GET, no app headers, no auth, to
  `https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Alt`.
- Revalidated 2026-12-18, fetched twice byte-identical (464,408 B):
  Version **20.14**, **35 servers** (all free, NoobLevel 0),
  **293 tweaks** (125 with Payload), **3,929/3,929 field envelopes
  open, 0 sealed** (293 plain `NOOB_DEV` Flag strings remain).
- Envelope: Base64 → XXTEA (custom delta `0x9A7393B4`, key = first
  16 bytes of UTF-8(33 × U+3164)) → JSON; fields E = AES-256-CFB128
  (top level + Servers incl. nested V2ray/SlowDNS/UDP), F =
  AES-256-CBC/PKCS7 (Tweaks). Generic scan tries F (padding) then E
  (UTF-8 printable; Unicode Cf allowed — the live `Message` contains
  a zero-width space).
- Seed `res/raw/noobdev.js` (included): Version 1.0.1, 1 server /
  1 tweak, 27/27 envelopes open.
- `server_catalog_decoder.py` exposes `run(bytes) -> str` for the
  bridge. Standard library only, no pycryptodome.

## Files

- `.asl` — NoobCrypt mode 1: `Base64(IV[16] || AES-256-CBC(
  "ASL TUNNEL VPN" || JSON))`, random IV. Inner profile fields are
  mode 0 AES-256-GCM under the same native key; the embedded Server
  JSON string carries Name/Flag/Info sealed with catalog cipher E.
  `file_decoder.py` decodes it (engine CLI contract: one JSON
  document on stdout), generic recursive scan GCM → CBC → CFB,
  sealed fields reported in `decryptionStatus`.
- Password: `isPassON`/`MyPass` is an app gate (the password travels
  in clear inside the JSON). The decoder verifies a supplied
  password against it: credentials arrive as JSON on stdin, exit 3
  with `PASSWORD_REQUIRED` / `AUTH_FAILED`. File format declares
  `credentialFields: ["password"]`.
- Verified by deterministic synthetic round-trips sealed with the
  real method. **No real user-exported `.asl` yet.**
- `.ovpn` — standard OpenVPN profile, no app-specific crypto. Not
  registered (generic format).

## Texts / cloud

- `vmess://`, `vless://`, `trojan://`, `ss://` — standard v2rayNG
  import, already handled generically. No own text scheme.
- `asl://<20 chars>` — the app's cloud-export link
  (`ExportActivity.l` generates the id). Its resolution endpoint was
  never identified and no real exported link sample exists, so it is
  documented here, **not registered and not connected**. Pending a
  real `asl://` link.

## Honest limits

- No real user-exported `.asl` file or CONFIG KEY yet (synthetic
  round-trip only, now with the correct native key).
- No live connection tested; no real `asl://` link sample.
- NoobCrypt modes 2 (ChaCha20) and 3 (ChaCha20-Poly1305) layouts
  not mapped; `.asl` uses modes 0 and 1 only.

## Files in this directory

- `asltunnel.py` — catalog + file decoder (stdlib only, self-test)
- `server_catalog_decoder.py` — bridge entry point `run(bytes)->str`
- `file_decoder.py` — engine CLI adapter for `.asl` (stdin password)
- `noobdev.js` — bundled seed catalog from the APK
- `ASL_Tunnel.png` — app icon (`res/drawable/icon.png`)
- `manifest.json` — integration metadata
