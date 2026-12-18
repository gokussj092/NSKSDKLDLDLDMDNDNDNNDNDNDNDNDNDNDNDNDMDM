# Results (2026-12-18)

- Live: GET https://strongteam.co/api/bottletunnel/btv1.txt,
  User-Agent `Bottle Tunnel VIP`. **HTTP 404** (276 B, twice; decoder
  `--url` -> DOWNLOAD_FAILED). No live catalog obtained; do not
  register CONNECTED until the endpoint answers 200.
- Asset `configfile.json` (577,480 chars plain Base64, KEY_FIELD):
  Version **1.01**, **1 Server / 659 Networks**,
  **10/10 field envelopes open, 0 sealed** (10 locations, 10 unique,
  all in Servers[0]: ServerIPHost/OVPNUser/OVPNPass/UDP_obfs/
  UDP_user/CustomCertificate/SlowDNSHost/SlowDNSKey/V2rayUUID/
  H2pass; includes 7 short 60-char envelopes; generic recursive
  scan, nothing dropped; Networks are plaintext).
- Decoder on the asset `--fields-partial --workers 4` verified
  end-to-end (1.01, 1/659, fields_failed 0, no decryptionStatus).
- Synthetic tests 8/8; catalog + file self-tests OK (file
  round-trips FILE with marker and FIELD without).
- Pending: live endpoint answering 200 (then verify live
  Version/servers/networks/fields), and a real `.bottle` exported
  on a phone (synthetic round-trip only).
- Status: PARTIAL honest (asset/file complete, live 404) /
  file VERIFIED_SYNTHETIC.
