# Tools

- `parse_pcln.py` — Go pcHeader at file off 0x13f5120 in
  libgojni.so; lists AndroidLibXrayLite funcs (EO/DO only).
- `disasm.py` — capstone disassembly of EO/DO (needs `pylibs/`
  with capstone next to the working copy, and `funcs.json` from
  parse_pcln.py; .text VA 0x5242c0, file off 0x5202c0).
- `dexscan.py` — finds const-string sites for the catalog URL in
  classes3.dex.
- `dexdis.py` — minimal dex disassembly of the MainActivity
  onResume coroutine that builds the Volley GET.
