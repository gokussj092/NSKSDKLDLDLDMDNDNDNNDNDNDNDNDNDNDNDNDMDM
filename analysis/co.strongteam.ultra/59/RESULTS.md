# Results — 2026-12-16 (CAT 116)

Verified with `tools/decrypt_ultra.py` (independent two-layer
decryptor) and cross-checked JSON-equal against the repo codec
(`server_catalog_decoder.py` offline mode):

- Embedded catalog v3.95: 56 servers, 859 networks,
  4,513 per-field blobs decrypted, 0 failures, 0 fields left sealed.
- Live remote catalog v5.53 (`https://strongteam.co/api/ultrasystem/ultrav3.txt`,
  no auth): 42 servers, 900 networks, 4,882 per-field blobs
  decrypted, 0 failures, 0 fields left sealed.
- File decoder: synthetic round-trip plain/internal/exported
  (marker letter index 3), every inner field opened including an
  unknown future field; tampered known field rejected.
  **Real exported .ultra sample: pending (none available).**

No decrypted catalog/profile JSON is stored in Git.
