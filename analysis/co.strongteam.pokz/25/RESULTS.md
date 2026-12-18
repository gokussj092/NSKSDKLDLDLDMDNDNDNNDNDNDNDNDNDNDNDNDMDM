# Results (2026-12-18)

| Source | Version | Servers | Networks | Field envelopes | Open | Sealed |
|---|---|---|---|---|---|---|
| Live catalog | 1.26 | 15 | 500 | 130 locations / 130 unique | 130 | 0 |
| Bundled asset | 1.01 | 13 | 495 | 6 | 6 | 0 |

Live body 515,985 bytes, sha256 in MANIFEST.json (deterministic, same
hash on two downloads). Total scalar fields: live 11,872; asset
11,709. Generic recursive scan over every string (no whitelist); hex
SlowDNSKey / V2rayUUID shapes excluded from envelope detection.
Nothing dropped or renamed.

File `.rylite`: synthetic round-trips with the real method (FILE with
marker, FIELD fallback, plain JSON, inner EO field) plus the real
asset/live envelopes. **No real exported `.rylite` sample yet** — that
is the only pending item; status is otherwise complete, not partial.
