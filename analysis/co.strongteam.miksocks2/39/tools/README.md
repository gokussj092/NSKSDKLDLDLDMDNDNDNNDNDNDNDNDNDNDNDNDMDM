`parse_pcln.py` locates the Go pclntab (0x411900) and lists
AndroidLibXrayLite functions; `scan_refs.py` extracts ADRP/ADD string
references and immediates per function (text VA 0xf2d920, VA->file
offset via LOAD segments); `disasm.py` disassembles one named function
with call-target names. Run against the extracted split
`lib/arm64-v8a/libgojni.so` (not redistributed here).
