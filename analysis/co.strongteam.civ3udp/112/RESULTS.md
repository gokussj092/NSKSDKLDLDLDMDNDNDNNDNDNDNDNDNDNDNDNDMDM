# Results (2026-12-18)

| Source | Version | Servers | Networks | Field envelopes | Open | Sealed |
|---|---|---|---|---|---|---|
| Live catalog | 2.19 | 15 | 232 | 699 locations / 699 unique | 699 | 0 |
| Bundled asset | 1.01 | 13 | 176 | 130 | 130 | 0 |

Live body 255,704 bytes, sha256 in MANIFEST.json. Total scalar fields:
live 5,012; asset 3,316. Generic recursive scan over every string (no
whitelist); hex SlowDNSKey / V2rayUUID shapes excluded from envelope
detection. Nothing dropped or renamed.

File `.fly`: synthetic round-trips with the real method (FILE with and
without marker, FIELD fallback, plain JSON, inner EO field) plus the
real asset envelope. **No real exported `.fly` sample yet** — that is
the only pending item; status is otherwise complete, not partial.
