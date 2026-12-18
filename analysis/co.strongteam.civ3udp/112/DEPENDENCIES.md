# Dependencies

- Decoder: Python >= 3.10, standard library only (pure Argon2id +
  AES-GCM included). Fast path optional: argon2-cffi + PyCryptodome
  (required in practice for the 699 live field envelopes; the worker
  already pins both).
- Analysis tools: capstone (disasm), Pillow (icon conversion).
