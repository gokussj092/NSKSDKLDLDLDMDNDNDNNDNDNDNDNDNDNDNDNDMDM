# 90NET VPN 3.0

- Package: `com.ninetynetvpn.org`, versionName `3.0`, versionCode `30`
- Catalog: CONNECTED, live verified 2026-12-18
- File: `.90net` (synthetic verified; real exported sample still missing)
- Text/cloud: `90net://` is a Firebase Storage object reference, not an
  offline text scheme; intentionally not registered

## Catalog

The app does a plain GET (no app headers) to its hardcoded
`raw.githubusercontent.com/mrupco/net9vpn0/refs/heads/main/90netold.js`
URL. Body: `Base64(XXTEA-custom(JSON))` with delta `0x9A7393B4` and a
hangul-filler key. Inner fields: AES-256-CFB128 (top level + Servers)
and AES-256-CBC/PKCS7 (Tweaks), both with fixed key/IV constants from
this APK. The decoder scans every Base64-shaped string recursively
(CBC padding first, then CFB printable check), no whitelist.

Verified 2026-12-18 (two identical downloads, HTTP 200, 202,480 B):
live Version `4.0.64`, 37 servers, 115 tweaks (networks),
1,820/1,820 field envelopes open, 0 sealed. Bundled seed
`noobdev.js` (from `res/raw/noobdev.js`): Version `1.0.1`,
1 server / 1 tweak, 29/29 fields open.

Result JSON is data only: `DefUpdateURL`, `updater`, `cardLink` and
the five ad-unit ID fields are dropped. A field that ever stays
sealed is left encoded and reported in `decryptionStatus`.

```bash
python3 NinetyNet_VPN.py --url            # live catalog
python3 NinetyNet_VPN.py --file body.txt  # saved body / seed
python3 NinetyNet_VPN.py --self-test      # bundled seed check
```

## File `.90net`

NoobCrypt native mode 1: `Base64(IV[16] || AES-256-CBC/PKCS7)` over
`"90NET VPN" || JSON`; inner fields mode 0 AES-256-GCM; the embedded
Server JSON string carries catalog-CFB fields. Generic recursive
scan. If the export is password-gated (`isPassON`), pass
`--password`; it is checked against `MyPass` like the app dialog.

```bash
python3 NinetyNet_VPN_archivos.py --file config.90net [--password ...]
python3 NinetyNet_VPN_archivos.py --self-test   # synthetic round-trip
```

Standard library only (Python >= 3.10). A real `.90net` exported by
the app on a phone and a real `90net://` cloud link are still
missing; do not claim either as verified.
