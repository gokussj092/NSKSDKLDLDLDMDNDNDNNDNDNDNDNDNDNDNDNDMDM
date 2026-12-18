# Tools

Analysis was done with a small hand-written dex parser/disassembler,
an LSParanoid string resolver (`OL0.v(long)`, 11 chunks verified), a
binary AndroidManifest parser and `readelf`/`objdump` on
`libwg-pro.so` (`Nbdecrypt`/`Nbencrypt` key reference). jadx output
was used where available with paranoid strings substituted. The
tools themselves and the APKS/live body stay out of the repo; the
recovered method is documented in `../ANALYSIS.md` and in the
decoder module docstrings.
