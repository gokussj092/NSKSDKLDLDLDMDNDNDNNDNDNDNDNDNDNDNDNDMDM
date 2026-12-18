# Dependencies

- Decoder: Python >= 3.10, standard library only (pure Argon2id +
  AES-GCM included). Fast path optional: argon2-cffi + PyCryptodome
  (field envelopes; the worker already pins both).
- Analysis tools: capstone (disasm), Pillow (icon conversion).
