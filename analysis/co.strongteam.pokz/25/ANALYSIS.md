# RY Tunnel Lite v1.11.27.1 — analysis

Package `co.strongteam.pokz`, versionName `v1.11.27.1`, versionCode 25
(binary AndroidManifest; the `_5_` in the APKS filename is not the
versionCode). Splits: base + arm64_v8a + es + xhdpi. StrongTeam/Sandok
family: v2rayNG fork (`com.v2ray.ang`), Go core `libgojni.so`
(AndroidLibXrayLite).

## Prior SP-DECODE state (remote CAT 136, 8b942c6e)

None: no live card, no supplied integration, no icon, no `.rylite`
suffix in file-formats, no text scheme. New app.

## Method (disassembly of this APK's libgojni.so)

Go pcln table parsed with `tools/parse_pcln.py`; AndroidLibXrayLite
functions CU/Encrypt/decrypt/EO/DO disassembled with capstone
(`tools/disasm.py`, `tools/scan_refs.py`).

- Catalog: `POST https://strongteam.co/api/rytunnelnew/`, form body
  `hash=xsandokUpdatex`, `Content-Type:
  application/x-www-form-urlencoded`, User-Agent `Go-http-client/1.1`
  (CU builds exactly that). Response Base64 with one marker letter
  inserted at index 3 (length 1 mod 4; decrypt() strips index 3).
- Envelope: `Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce,
  AAD=salt))`, `key = Argon2id(password, salt, t=3, m=1024 KiB, p=1,
  32 B)`. KEY_LIVE (.rodata 0x365644, 32 B) = live + `.rylite`
  export; KEY_FIELD (.rodata 0x365664, 32 B) = asset (plain Base64,
  no marker) + inner EO fields. Literal values live only in the
  decoder scripts; they are the shared StrongTeam new-core constants
  (also BC Net Lite build 15).
- File: `.rylite` (`application/x-rylite`, ConfigFileParser).
- Text: no own scheme; generic `v2rayng` only.
- HMAC: no separate file/catalog HMAC; integrity is the AES-GCM tag of
  the envelope and of each field. VPN connection authentication was
  not audited (out of scope).
