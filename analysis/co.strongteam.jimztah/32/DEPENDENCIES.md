# Dependencies

- Python >= 3.10, standard library only for the outer envelope
  (pure Argon2id + AES-GCM + HMAC included).
- Optional fast path: argon2-cffi + PyCryptodome (required in
  practice for the 72 inner field envelopes at Argon2id
  m=65536 KiB p=4).
- Analysis tools: capstone (disassembly), Pillow (icon webp->PNG).
