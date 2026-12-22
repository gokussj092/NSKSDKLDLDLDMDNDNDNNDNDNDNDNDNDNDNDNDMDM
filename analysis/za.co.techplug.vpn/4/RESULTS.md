# Results — TECHPLUG VPN 1.0.3 (code 4)

Counts only; no account values, hosts, SNI, UUIDs or credentials are
recorded here.

## Live catalog (2026-12-22, operator code)

- Assigned profiles: 1
- Connects fetched: 1 (lease released afterwards)
- Decoded document leaves: 105
- Sealed fields: 0 — complete
- Profile: engine xray, port 443, TLS min 1.2, `insecure_tls` false,
  enabled
- Config: 1 tun inbound, 3 outbounds (1 vless tunnel over
  WebSocket+TLS with `allowInsecure` false, dns-out, blackhole block),
  1 DNS server entry, 3 routing rules
- Exit-location fields in the profile: empty / unverified
- Re-activation presented the same derived device public key; the
  registered device count stayed stable (one broker device)

## Decoder (synthetic bundle)

- Synthetic 1-profile bundle: decoded complete, 58 leaves, sealed 0
- lease/lease_seconds/token/code keys stripped at every level
- 8 malformed bundles rejected (empty, `{}`, wrong kind, empty
  profiles, empty connects, unknown top-level key, connect/profile id
  mismatch, config without outbounds)
- `decode_bundle` and `decode_catalog` return identical (doc, stats)

## Static / forensic

- Permissions: 5, none dangerous
- Trackers/ads/analytics SDKs found: 0
- Exported components: launcher activity only
- Security verdict: **dudosa** (see ANALYSIS.md for evidence)
