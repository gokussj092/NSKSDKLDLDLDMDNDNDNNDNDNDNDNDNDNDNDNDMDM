# REPRODUCE — TeamHz Plus 16.2/code 162

1. Unzip the .apks; identity from base AndroidManifest.xml
   (rx.teamhz.plus, 16.2, code 162); native libs in arm64 split.
2. Bundled: decode `assets/flags/lulu.png` / `r4c8.dat` with
   `decoders/Python/apps/TeamHz_Plus/TeamHz_Plus_archivos.py`.
3. Live: plain GET both paired sources already registered for
   `teamhz-plus` in the provider (URLs live only in operative
   scripts, never in result JSON); feed the paired bundle to
   `server_catalog_decoder.run()`; expect Version 396/406,
   42+1 entries, 98 unresolvedFields.
4. Text: `hexsecure://` via `text_decoder.py`; embedded samples
   are in `libhexsecure.so` strings.
Requires Python + PyCryptodome for the operative decoder.
