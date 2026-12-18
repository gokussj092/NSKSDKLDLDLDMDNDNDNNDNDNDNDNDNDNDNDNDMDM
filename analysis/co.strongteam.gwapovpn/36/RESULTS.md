# Results (2026-12-18)

- Live: GET https://anuambiav2ray.xyz/api/app?json=306e72da5fbed8326225,
  User-Agent `TSM King PRO`. HTTP 200, 990,149 B, sha256
  `4099ffe9a230f47348d7cdea39a9882ceb1ae6e1bb10d353987eeddaf99edd9e`
  (identical in two downloads). Base64, marker letter at index 3
  (length 1 mod 4). Version **1.28**, **62 Servers / 748 Networks**,
  **1,832/1,832 field envelopes open, 0 sealed** (1,832 locations,
  1,826 unique; generic recursive scan, nothing dropped; includes 529
  short 60-char envelopes; no envelope-shaped strings remain after
  decoding). Field keys: Payload/SNI/V2rayConfig/V2rayAddress/
  V2rayHost/V2raySNI x202 each, server fields x62 each
  (ServerIPHost/OVPNUser/OVPNPass/UDP_obfs/UDP_user/
  CustomCertificate/SlowDNSHost/SlowDNSKey/V2rayUUID/H2pass).
- Asset `configfile.json`: Version 1.01, 61/739, 1,696 locations
  (1,690 unique), 1,696/1,696 open, 0 sealed.
- Decoder `--url --fields-partial --workers 4` verified end-to-end
  (1.28, 62/748, fields_failed 0, no decryptionStatus). Note: a
  duplicate Accept-Encoding header makes this server close the
  connection; fetch_catalog uses conn.request (patched + verified).
- Synthetic tests 8/8; catalog + file self-tests OK.
- Pending: real `.tsm` exported on a phone (synthetic round-trip only).
- Status: VERIFIED (live complete) / file VERIFIED_SYNTHETIC.
