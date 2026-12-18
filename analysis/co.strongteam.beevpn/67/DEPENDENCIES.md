# Dependencies

- Decoders: Python >= 3.10 standard library only; optional fast path
  argon2-cffi + PyCryptodome (required in practice for field
  envelopes; worker provides it).
- Analysis: jadx (manifest/resources), capstone (AArch64 disassembly),
  Python 3.12. No APK, live body, or credentials stored in Git.
