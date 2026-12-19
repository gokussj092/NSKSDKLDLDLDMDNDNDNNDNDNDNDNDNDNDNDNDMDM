# Zynet VPN 0.0.23 (code 23)

Package `codes.juanscript.zynet`. PARTIAL honest: file/text complete
(synthetic), live catalog + cloud sealed by Play Integrity/device
identity.

- File: `.zynet` (content = `zynet-server://v1|v2/...` text).
  Real exported sample missing.
- Text: `zynet-server://v1/` base64url(JSON) plain;
  `zynet-server://v2/` base64url(iv12 || AES-256-GCM(JSON)+tag,
  AAD = prefix). `zynet-payload://v1|v2/` same envelope.
  Real link missing.
- Cloud: 8-char code, `GET /api/transport/load`, device-identity
  sealed, not connected. Real code missing.
- Catalog: `GET /api/catalog?users=62,63` + Play Integrity session
  header; anonymous HTTP 403 `device_identity_required`.
  Pedro sends catalog from phone via channel.
- Self-test: `python3 Zynet_VPN.py --self-test` (8/8).
