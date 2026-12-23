# MobiVPN 0.0.157 (code 157)

Package `codes.juanscript.vpn`. CAT 168, not deployed. Text complete
(synthetic), live catalog sealed by Play Integrity + RSA.

- Text: `mobi://2:` / `mobi://3:` (device-lock password suffix) and
  v1 legacy; shared JuanScript codec extended in CAT 168.
  Real `mobi://` code missing.
- File: no own extension observed (paste-code import only);
  `.mobi`/`.juan` already registered as JuanScript.
- Cloud: cloud import code in UI, not connected; real code missing.
- Catalog: `GET /api/catalog` + Play Integrity session +
  `sealed_connection` RSA records. No bypass. Pedro sends catalog
  from phone via channel.
- Forensic verdict: DOUBTFUL (see analysis/codes.juanscript.vpn/157).
- Self-test: `python3 MobiVPN.py --self-test` (3/3).
