# Results (2026-12-20)

- Live: HTTP 200, 1,367,665 bytes, Version 5.54, 40 servers /
  900 networks, 20,294 leaves, 4,862 listed field envelopes,
  4,862 opened, 0 sealed, 0 candidates after the generic scan,
  nested V2rayConfig JSON strings carry no encrypted values.
- Bundled asset configfile.json: Version 3.95, 56/859, 17,622
  leaves, 4,513/4,513 fields, 0 sealed, 0 candidates after.
- Parallel field opening (workers=4) measured 113 s live / 108 s
  bundled on the 1.5-CPU sandbox; sequential is roughly 4x that
  and risks the 120 s catalog budget. The 6-vCore worker has room
  for 4 workers, as with the supplied family catalogs.
- Counts unchanged: 212 apps / 348 formats / 135 supplied /
  151 text, CATALOG_VERSION stays 164 (same tanda, not deployed).
