# SSH Tunnel 4.7 (.sshtun)

`com.coldplay.sshtunnel` versionName 4.7, versionCode 41. File-only:
the app has no server catalog; profiles are user-created and shared
as an encrypted `.sshtun` file or a one-time cloud link.

- Envelope `SSHT` v2, KDF id 1: Argon2id (65536 KiB, t=6, p=2, v=19)
  over the exporter's passphrase (minimum 12 chars, 16 when locked,
  sent separately from the file) + AES-256-GCM, AAD = 40-byte header
  (`SSHT|2|1|memory BE|t|p|salt16|nonce12`).
- Plaintext: space-padded (1024-byte multiple) JSON
  `{v,name,locked,expires,created,fields}`, returned whole.
- Optional outer `SSHD` wrap binds the file to one recipient device
  (RSA-wrapped AES key, private key in that phone's KeyStore):
  honest `UNSUPPORTED_VARIANT`, never guessed.
- Cloud `https://vpn.playsmarty.uk/c/<token>#<key>`: single-redeem
  reserve/complete, key in the fragment, optional authorized-device
  + hardware-attestation variant. Not fetched here, so a user's
  one-time link is never burned.
- Passphrase via stdin only (`worker_bridge.py`), exit 3
  `PASSWORD_REQUIRED` / `AUTH_FAILED` / `UNSUPPORTED_VARIANT`.
- Real sample verified envelope-only; passphrase not supplied.
  Synthetic round-trip complete. Icon: adaptive/vector in the APK,
  no raster icon extracted (file-only, no catalog card).
