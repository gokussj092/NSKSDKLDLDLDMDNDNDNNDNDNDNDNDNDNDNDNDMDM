# Tests — TECHPLUG VPN decoder

No test fixtures with real data are committed. The decoder was
verified with a synthetic `spdecode-techplug-v1` bundle:

- account object (with `token`/`code` keys that must be stripped),
- one xray profile,
- one connect whose config has a vless outbound (WebSocket + TLS,
  `allowInsecure: false`), dns-out and blackhole outbounds, tun
  inbound, DNS and routing sections, plus `lease`/`lease_seconds`
  keys that must be stripped.

Expected: `decode_bundle` and `decode_catalog` both return the clean
`{account, profiles, connects}` document (no lease/token/code
anywhere) and stats with `sealed == 0`, `servers == profiles ==
connects == 1`.

Rejection cases verified: empty input, `{}`, wrong `kind`, empty
profiles, empty connects, unknown top-level key, connect profile id
not matching profiles, and a config with no outbounds — all raise
`DecodeError`.

The live probe bundle (operator account) also decodes complete:
1 profile, 1 connect, 105 leaves, 0 sealed. Its contents are
credentials and are never committed or printed; only counts are
recorded in `../RESULTS.md`.
