# MSY VPN Tunnel 11.4.7 (build 157) — catalog decoder

Package `com.stunnel.dev`, classes `com.msyvpn.lite.*`, minSdk 32,
targetSdk 36. Pure Java/Kotlin, single dex, no native libraries.
Same app as the supplied **S Tunnel** card (`decoders/Python/apps/S_Tunnel/`,
same package and endpoint); both cards are kept, counts unchanged.

## Catalog (live, verified 2026-12-18)

Plain HTTP GET of the fixed catalog URL (in `msyvpn.py` and the broker
`downloadMsyVpn` downloader; never in the result JSON), no auth, no
custom headers. Body = AES-128-GCM envelope, nonce 12 B, key
SHA-256(app salt)[:16] — salt and endpoint unrotated in 11.4.7.
Verified twice: HTTP 200, 3,736 B, catalog **v97**, app 157/11.4.7,
**2 servers / 19 configs**, 191 leaf fields, **0 sealed**, decoded
bodies identical. Bundled `res/raw/servers.bin` (3,208 B) also opens:
v77, app 156/11.4.6, 1 server / 16 configs.

## What changed in 11.4.7 (vs 11.4.1/build 151)

- New transport **`udpx`** (index 16), present in the live catalog.
  The previous decoder dropped that config (18/19 served); now 19/19.
  `udpx` shares the UDP sequential/port-range options (`u_sp`/`u_pr`).
- New fdns fields **`z_fi`** (bool) and **`z_rr`** (int, default 25,
  range 1..3600), parsed and exported.
- Generic recursive scan: nested Base64 blobs that open with the app
  key are decrypted; ones that do not stay encoded and are reported
  in `decryptionStatus`. Unknown/future keys and entries with future
  transports are preserved verbatim — nothing is dropped.
- Pure-Python AES-GCM (stdlib only); the old module required
  pycryptodome despite the manifest claiming stdlib.

## File / text / cloud

- **File:** none. No extension, no `ACTION_VIEW`/`GET_CONTENT`
  (manifest is MAIN/LAUNCHER only; Config/Share activities are not
  exported). Config import/export is clipboard JSON
  (`{"configs": [...]}` or one object), synthetic verified; there is
  no registrable file route and no real exported sample to ask for.
- **Text:** no own URI scheme.
- **Cloud:** community configs (`/v1/cfg`, Base64 blob) sit behind a
  device account (Bearer uid.secret, secret in AndroidKeyStore);
  not connected, no credentials fabricated. The blob codec itself is
  verified synthetic (`--community-blob`).

No downloaded/local catalog from Pedro is needed: the catalog is a
public GET verified from here, twice.
