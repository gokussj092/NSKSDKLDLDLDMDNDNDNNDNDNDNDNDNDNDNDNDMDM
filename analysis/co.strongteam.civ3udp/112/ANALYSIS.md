# FLY NET VPN FlynetV4 — analysis

Package `co.strongteam.civ3udp`, versionName `FlynetV4`, versionCode 112
(binary AndroidManifest; the `_1_` in the APKS filename is not the
versionCode). Splits: base + arm64_v8a + es + xhdpi. StrongTeam/Sandok
family: v2rayNG fork (`com.v2ray.ang`), Go core `libgojni.so`
(AndroidLibXrayLite, updater.go).

## Prior SP-DECODE state (remote CAT 135, 8039dc12)

Only the frozen C0 `ultra.py` file route: suffixes `.flynet`/`.flynetvpn`
in `file-formats.json`, profile `flynetvpn` with the same two format
passwords and endpoint. No live card, no supplied integration, no icon,
and the real export suffix `.fly` was not registered.

## Method (disassembly of this APK's libgojni.so)

Go pcln table at file offset 0x13f98a0; `.text` VA 0x5258c0 / file offset
0x5218c0. Functions: CU VA 0x1016940, Encrypt 0x1013a30, decrypt
0x1013cd0, EO 0x10141c0, DO 0x10145f0 (entry offsets +0x5258c0).

- Catalog: `GET https://strongteam.co/api/flynet/v1/` with header
  `User-Agent: FLY NET VPN`, no body/hash (CU builds exactly that).
  Any other agent, or a POST form hash, answers 404 `Invalid App Code`
  (verified). Response Base64, no marker letter.
- Envelope: `Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce,
  AAD=salt))`, `key = Argon2id(password, salt, t=3, m=8192 KiB, p=1,
  32 B)`. KEY_LIVE (.rodata 0x34f94e) = live + `.fly` export;
  KEY_FIELD (.rodata 0x34c85f) = asset + inner EO fields. Literal values
  live only in the decoder scripts; they match the frozen C0 profile
  (no rotation in this build).
- File: `.fly` (`application/x-fly`, ConfigFileParser); `.flynet` /
  `.flynetvpn` kept as aliases. Marker letter at index 3 tolerated.
- Text: no own scheme; generic `v2rayng://install-config` /
  `install-sub` only.
- HMAC: no separate file/catalog HMAC; integrity is the AES-GCM tag of
  the envelope and of each field. VPN connection authentication was not
  audited (out of scope).
