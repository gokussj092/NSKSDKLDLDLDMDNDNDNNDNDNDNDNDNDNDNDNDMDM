# Tools

- `parse_pcln.py` — Go pcln function table of libgojni.so (place the .so
  beside it; writes funcs.json).
- `disasm.py` — capstone disassembly of CU/Encrypt/decrypt/EO/DO with
  .rodata string annotation (needs funcs.json from parse_pcln.py).
- `count_fields.py` — generic field-envelope counter for a decrypted
  catalog JSON (counts/locations only, never values; keys are imported
  from the decoder, not duplicated here).
