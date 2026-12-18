`parse_pcln.py` locates the Go pclntab (0x411960) and lists
AndroidLibXrayLite functions (entry offsets relative to .text VA
0xf2dda0, file offset 0xf29da0); `scan_refs.py` extracts ADRP/ADD
string references and immediates per function; `disasm.py`
disassembles one named function with call-target names. Run against
the extracted split `lib/arm64-v8a/libgojni.so` (not redistributed
here), with capstone available as `pylibs/` or installed.
