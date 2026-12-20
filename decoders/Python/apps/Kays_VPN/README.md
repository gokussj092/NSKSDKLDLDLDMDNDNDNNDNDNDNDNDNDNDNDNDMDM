# Kays VPN 0.1.67/code167

Package `com.example.kaysvpn`. CAT 161 integration: live catalog,
`.kvpn` file and `kvpn1:` sealed text.

## Routes

- **Cloud (CONNECTED, honest partial):** the broker performs the
  Supabase RPCs `kv_app_boot`, `kv_app_catalog` and one sealed
  `kv_app_payload2` per plug/server, decrypts each payload
  (HMAC proof + AES-256-CBC/HMAC reply) and packs a bundle for the
  offline worker. Plugs/servers open complete; requestable entries
  are not assigned to the server device (payload2 answers HTTP 403
  "Not assigned") and ship as metadata + `payloadMissing` with
  `decryptionStatus.complete=false`. No Play Integrity/AppCheck.
- **File `.kvpn`:** v2 (local epoch-0 / server boot-epoch), legacy
  v1 and KVP3 passphrase containers.
- **Text `kvpn1:`:** Base64 of the same `.kvpn` bytes.

## Secrets (never in git)

Web container env: `SPDECODE_KAYS_API_KEY`, `SPDECODE_KAYS_APP_KEY`,
`SPDECODE_KAYS_PAYLOAD_SECRET`, `SPDECODE_KAYS_DEVICE_ID` (the
server's own stable device id, never a user's phone id).
Decoder-worker env: `SPDECODE_KAYS_LOCAL_SECRET`,
`SPDECODE_KAYS_BOOT_KEYS` (JSON boot keys; rotate when the server
epoch rotates — the live catalog always fetches fresh boot keys).
The engine forwards the worker pair only to this app's children.

## Limits

- Device-locked `.kvpn`/`kvpn1:` files need the online unlock step
  with the exporting device's integrity data; the offline worker
  returns an explicit partial document instead.
- KVP3 needs the user's passphrase (`PASSWORD_REQUIRED` /
  `AUTH_FAILED`).
- No real `.kvpn` sample has been supplied yet; file/text routes
  are verified with synthetic round-trips of the exact containers.
- Result JSON is decrypted data only: no RPC URLs, apikey, app
  key, ad IDs or device profile identity.
