# Ultra Tunnel 1.0.8.8 (build 59) — co.strongteam.ultra

CAT 116, 2026-12-16. The live catalog card/provider (`ultra-tunnel`)
already existed; this delivery completes the app: reverified catalog
plus a complete `.ultra`/`.ut`/`.ultratunnel` file decoder.

## Crypto (two layers, both verified complete)

Argon2id(t=3, m=8192 KiB, p=1, len=32) + AES-256-GCM,
blob = base64(salt16 || nonce12 || ciphertext+tag), AAD = salt.

1. Outer catalog blob: embedded `assets/configfile.json` uses the
   embedded password; remote `ultrav3.txt` uses the twin remote
   password with one random letter inserted at index 3 of the Base64.
2. Per-field blobs (ServerIPHost, OVPNUser/Pass, UDP_obfs/user,
   CustomCertificate, SlowDNSHost/Key, V2rayUUID, H2pass, Payload,
   SNI, V2rayConfig, V2rayAddress/Host/SNI, BugDNS, ...): embedded
   password in BOTH embedded and remote catalogs. Plaintext fields are
   left untouched; a string is replaced only when it authenticates.

Passwords are the constants already pinned in
`decoders/Python/ultra.py` (`VPNS_SD["ultratunnel"]`) and reused by
`decoders/Python/apps/Ultra_Tunnel/codec.py`; they are not repeated here.

## File format (.ultra)

Exported profile = same envelope with the remote password + marker
letter at index 3; import also accepts the internal envelope
(embedded password, no marker) and clear JSON. Inner fields use the
embedded password. `file_decoder.py` decrypts EVERY inner field blob
(known contexts fail-closed; any other authenticating blob also
opened), removes nothing. The frozen C0 `ultra.py` route (11 inner
fields, added `_vpn_type`) stays as worker fallback.

**Pending:** no real exported `.ultra` sample was available on
2026-12-16; export framing is implemented from the app code and
covered by synthetic round-trip tests only.

## HMAC audit

- File/catalog integrity: AES-256-GCM tags on outer envelope and every
  per-field blob (authenticated, fail-closed for known fields). No
  separate HMAC in the format.
- Transport integrity: HTTPS GET to the fixed vendor endpoint, no
  auth, no redirects accepted by the decoder CLI.
- VPN connection authentication: not assessed; SP-DECODE only decodes
  configurations, it does not establish the tunnel.
