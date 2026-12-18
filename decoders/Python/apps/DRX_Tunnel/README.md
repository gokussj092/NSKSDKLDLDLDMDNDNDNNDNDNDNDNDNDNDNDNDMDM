# DRX TUNNEL 1.1 (com.drxtunnel.app, code 2)

File/text decoder for `.drx` profile exports (Option 1: Servers +
Networks). No live catalog, no catalog card: the app imports user
profiles only and ships no server-list endpoint.

## Formats

- `DRX4:` passphrase (current): `base64(0x04 || iterations int32BE ||
  salt16 || iv12 || ct+tag)`, PBKDF2-HMAC-SHA256 (600000 factory
  iterations) + AES-256-GCM with AAD = 33-byte header, plaintext
  gzip(JSON). Complete JSON returned, every field kept.
- `DRX2:` / `SKYVPN1:` passphrase (legacy): `base64(salt16 || iv12 ||
  ct+tag)`, PBKDF2-HMAC-SHA1 200000 + AES-256-GCM, gzip(JSON).
- Plain-JSON `.drx` profiles, as the app importer accepts.
- Inner per-field layer (`FileUtils.hideJson/showJson`): `ServerIP`,
  `ServerCloudFront` (e.g. the full `vless://` link), `ServerHTTP`,
  `ProxyHost`, `Username`, `Password`, `ovpnCertificate` in
  `Servers[]` and `SNI`, `NetworkPayload`, `SquidProxy`,
  `NetworkFrontQuery`, `NetworkBackQuery`, `SSLSNI`, `SSLPayload`
  in `Networks[]` are Base64 blobs of XXTEA (non-standard DELTA
  772515655, embedded key `"4669"` zero-padded to 16 bytes) over the
  UTF-8 of the text with each UTF-16 unit shifted +4669 twice.
  Returned in clear (`show_json`/`unhide_profile` in
  `drx_tunnel.py`); values that are not valid blobs are left as-is,
  as the app tolerates.
- `DRX1:` sealed to the exporting installation (non-exportable
  AndroidKeyStore AES key) and `DRX3:` sealed to one paired phone
  (RSA-2048 OAEP wrap): reported sealed-honest
  (`sealed_app_bound` / `sealed_paired_device`, 0 fields decrypted),
  never faked.

Exporter passphrase travels on stdin via `worker_bridge.py`
(exit 3 `PASSWORD_REQUIRED` / `AUTH_FAILED`); `credentialFields:
["password"]`. Cloud text `DRX4:`/`DRX2:`/`SKYVPN1:` (and sealed
`DRX1:`/`DRX3:`) is wired in `cloud/workers/python/text_bridge.py`.

## Verification

Real sample 2026-12-18 (`2TRIALDRXSKY_0_8lm8.drx`, DRX4, 600000
iterations) verified complete with the exporter passphrase
(supplied separately, not stored here): 2 VLESS servers whose
`ServerCloudFront` blobs open to full `vless://` links (WS+TLS,
port 443) and 1 V2Ray network whose `SquidProxy` opens to the
`[Default]` placeholder; re-hiding the clear values reproduces the
original blobs exactly. Synthetic DRX4/DRX2/SKYVPN1 and
hideJson/showJson round-trips decrypt complete; see
`test_drx_tunnel.py` (9 tests, real sample via `DRX_SAMPLE` +
`DRX_PASSWORD` env).
