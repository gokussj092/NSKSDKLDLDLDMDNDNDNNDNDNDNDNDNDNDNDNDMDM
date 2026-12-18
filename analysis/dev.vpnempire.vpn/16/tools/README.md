`parse_pcln.py` locates the Go pclntab (0x411960) and lists
AndroidLibXrayLite functions; `scan_refs.py` extracts ADRP/ADD string
references and immediates per function (.text file offset 0xf28e70,
VA 0xf2ce70); `disasm.py` disassembles one named function. Run
against the extracted split `lib/arm64-v8a/libgojni.so` (not
redistributed here), with capstone available as `pylibs/` or installed.
