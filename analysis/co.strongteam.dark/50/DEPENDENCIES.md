# Dependencies

- Python >= 3.10, standard library only for the outer envelope
  (pure Argon2id + AES-GCM included).
- Optional fast path: argon2-cffi + PyCryptodome (required in
  practice for the 240 inner field envelopes at Argon2id
  m=1024 KiB).
- Analysis tools: capstone (disassembly), Pillow (icon webp->PNG).
