# Zynet VPN 0.0.23 / code 23 — analysis

- Package `codes.juanscript.zynet` (juanscript, same family as Vex
  Tunnel), PairIP application/license check, single classes.dex.
- Text: `zynet-server://v1/` base64url(JSON) plain (locked=false);
  `v2` base64url(iv12||AES-256-GCM(JSON)+tag, AAD=prefix, locked=true);
  `zynet-payload://v1|v2/` same envelope for payload profiles
  (name/service/mode/sni/proxy/port/payload). Classes p91/kn0/ax0.
- File: share writes `shared_servers/<uuid>/<name>.zynet` with the
  zynet-server text, FileProvider `.server-shares` (class xy0/uc1).
- Cloud: 8-char code -> `GET https://host.hmacreation.com/api/transport/load`
  (code + app access_password; value never recorded here) with app
  headers; dummy code live: HTTP 426 app_update_required without app
  headers, HTTP 403 device_identity_required with them. Not connected.
- Catalog: `GET /api/catalog?users=62,63`, headers X-App-Package,
  X-App-Version-Code 23, X-App-Version-Name 0.0.23, X-Content-User-Id 62,
  X-Zynet-Xray-Payload-Proxy 1, X-Play-Integrity-Session (Play Integrity
  session rd1), optional X-Reward-Device-Id/If-None-Match. Response
  data: servers, prebuilt_configs, prebuilt_hysteria, prebuilt_zivpn,
  prebuilt_udpx, prebuilt_xrays, third_party_configs. Anonymous live:
  HTTP 403 device_identity_required. No bypass/attestation fabricated.
- HMAC: no HMAC use found in file/text/catalog integrity paths audited
  (AES-GCM tag + Play Integrity session instead).
