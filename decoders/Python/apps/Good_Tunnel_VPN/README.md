# Good Tunnel VPN 1.0 (com.good.tunnel, versionCode 1)

- Catalog: CONNECTED live, verified 2026-12-22 (Version 5.1.4,
  8 servers / 25 tweaks, 400/400 field envelopes open, 0 sealed)
- File: `.arewrssdfsd` export and `.opdr` import intent, same
  AES-256-GCM envelope (synthetic verified; real exported sample
  still missing), password gate `isPassON`/`MyPass`
- Text/cloud: `seres://<20 lowercase alphanumerics>` is a Firebase
  Storage object reference, not an offline-decodable text scheme;
  not registered. QR payload is the same file envelope, no prefix.
- Icon: `res/drawable/icon.png` 512x512 (genuine Good Tunnel VPN
  artwork) resized to 192x192, SHA-256 `ed43f08940a2da546a41492f8fb5e20ef75b5404360412bc498448d465e6990a`; the launcher
  mipmap is a JEZ PROXY leftover and was not used.

## Catalog

Plain GET (no app headers, no token) to the decrypted
`DefUpdateURL`:
`raw.githubusercontent.com/uptechvpn/Good-tunnel-/refs/heads/main/Good%20tunnel`

Outer `Base64(XXTEA-custom(JSON))` (delta `0x9A7393B4`, key first
16 bytes of UTF-8(33 x U+3164)); inner fields E =
`Base64(AES-256-CFB128)` (top level + Servers) and F =
`Base64(AES-256-CBC/PKCS7)` (Tweaks), generic recursive scan, no
whitelist. Result JSON drops `DefUpdateURL`/`updater`/`cardLink`
and the five ad-unit IDs (data only); sealed fields, if any ever
appear, stay encoded with `decryptionStatus`.

```bash
python3 Good_Tunnel_VPN.py --self-test   # bundled seed noobdev.js
python3 Good_Tunnel_VPN.py --url         # live catalog
python3 Good_Tunnel_VPN.py --file body.txt
```

## File `.arewrssdfsd` / `.opdr`

`Base64(nonce[12] || AES-256-GCM(key, nonce, "Good Tunnel VPN" ||
JSON) || tag[16])`, key = first 32 bytes of UTF-8(SX.a). Inner
sealed fields use the same GCM envelope; the embedded Server JSON
uses the catalog CFB cipher. Generic recursive scan
GCM -> CBC -> CFB.

```bash
python3 Good_Tunnel_VPN_archivos.py --self-test
python3 Good_Tunnel_VPN_archivos.py --file config.arewrssdfsd [--password ...]
```

Standard library only (Python >= 3.10). A real `.arewrssdfsd` or
`.opdr` exported by the app on a phone and a real `seres://` cloud
key are still missing.
