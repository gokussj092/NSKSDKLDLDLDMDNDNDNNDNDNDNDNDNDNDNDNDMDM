# Tools

El decoder de producción es la herramienta:
`decoders/Python/apps/MSY_VPN/msyvpn.py` (`--download`,
`--decrypt`, `--parse-config`, `--community-blob`, `--self-test`)
y el adapter `server_catalog_decoder.py`. La investigación usó
parsers propios de manifest/dex (strings y desensamblado) para
confirmar identidad, ausencia de intent-filters de archivo/texto,
la sal vigente y las claves `z_fi`/`z_rr`.
