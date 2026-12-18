# Tools

- `parse_pcln.py` — Go pcln function table of libgojni.so (expects
  `split/lib/arm64-v8a/libgojni.so` under the work dir; writes
  funcs.json).
- `scan_refs.py` — capstone scan of AndroidLibXrayLite .rodata string
  references (writes refs.json).
- `disasm.py` — capstone disassembly of named functions (needs
  funcs.json from parse_pcln.py).
