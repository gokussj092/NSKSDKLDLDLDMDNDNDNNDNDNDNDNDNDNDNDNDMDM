# Resultados — MNR TUNNEL PRO 3.2

| Ruta | Estado | Evidencia |
|---|---|---|
| Catálogo vivo | CONNECTED, completo | GET `mnrprojson` 200 dos veces, 406,188 B, mismo SHA-256 `a06567aa…e610b`; Version 62.00, 17 Servers, 30 HTTPNetworks + 83 SSLNetworks, 317/317 campos, 0 sellados |
| Catálogo seed | completo | `assets/mtkConfig.zip` → `mtk.hs` Version 50.57, 5/4+4, 48/48 campos, 0 sellados |
| Archivo importado | sintético verificado | mismo sobre que el catálogo; round-trip determinista hide/show; falta muestra real exportada/importada; sin sufijo registrable |
| Texto propio | no registrable | sin esquema propio en manifest/DEX |
| Nube | no existe que conectar | config_url/account_api = marcador `url`; cloud_*_api vacíos |

- Escaneo genérico recursivo sobre todas las cadenas, sin
  whitelist; nada se quita salvo las 4 claves de endpoints del
  vendedor en el resultado (solo datos). Sellados: 0 en seed y
  vivo; si aparecieran quedarían codificados con
  `decryptionStatus`.
- Parecidos planos (`true`, `8080`, `ovpn`, `aaaa`, `1080`,
  `v2ray443`, `ogcp`) quedan intactos: son más cortos que el
  sobre real mínimo (12 caracteres Base64).
- Conteos staging: apps 183 → 184, supplied 107 → 108,
  formatos 329 sin cambio, texto sin cambio.
- Pendiente: muestra real de archivo importado/exportado;
  despliegue con ambos comandos cuando el coordinador lo autorice
  (CAT +1 una sola vez en la entrega coordinada).
