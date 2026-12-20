# Reproducir

- Vivo: GET a las dos fuentes fijas del decoder con Accept
  application/octet-stream y UA Dalvik; decodificar con
  `decoders/Python/apps/SuperFlash_VPN/server_catalog_decoder.py --all`.
  No guardar catalogos reales ni credenciales en Git.
- Local: `python -m unittest tests.test_superflash_vpn -v`
- Broker: `node --test cloud/web/tests/server-vpn-catalog.test.mjs`
- Conteo sin exponer datos: `tools/count_catalog.py <copia.sv5c>`
  imprime version/registros/hojas/no vacias usando el decoder del repo.
