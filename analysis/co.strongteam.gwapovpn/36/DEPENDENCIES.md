# Dependencies

- Python >= 3.10, standard library only for the outer envelope
  (pure Argon2id + AES-GCM included).
- Optional fast path: argon2-cffi + PyCryptodome (required in practice
  for the 1,832 inner field envelopes at Argon2id m=8192 KiB).
- Analysis tools: capstone (disassembly), Pillow (icon webp->PNG).
