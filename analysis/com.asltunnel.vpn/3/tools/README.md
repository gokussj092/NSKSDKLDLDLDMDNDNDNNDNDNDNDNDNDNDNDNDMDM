# Tools

Revalidation 2026-12-18 was done with a small hand-written dex
parser/disassembler (ExportActivity.j/l/n, Xp1.m/k reflection
wrappers, Lln.E/F/M), a binary AndroidManifest parser, and direct
byte search of `libwg-pro.so` for the NoobCrypt key at `.rodata`
0x185223 (hex-decoded 32 bytes; ASCII form absent). The previous
expediente tools (`asltunnel.py`, `xxtea.py`, `fieldcrypt.py`,
`tweakcrypt.py` from the 2026-11-27 analysis) stay in this
directory untouched as research history; note their native-key
constant is the wrong ASCII form documented in `../ANALYSIS.md`.
The operational decoder is
`decoders/Python/apps/ASL_Tunnel/asltunnel.py` (stdlib only, with
self-test). APKS and live body stay out of the repo.
