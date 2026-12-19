# RESULTS — MinaProNet 88.0.0 revalidación 2026-12-18

| Ruta | Estado | Evidencia |
|---|---|---|
| Catálogo vivo (servidores públicos) | CONNECTED, completo | GET v2ray-verified.json UA okhttp/4.12.0: 200 dos veces, 249.939 B, SHA-256 `dec03897…`; **374 entradas / 374 online / 39 países (348 ss, 14 vmess, 8 vless, 4 trojan), 7.106 campos hoja en claro, 0 sellados**; espejo jsDelivr idéntico |
| Catálogo MinaConfig | MUERTO, no cableado | updater, emergency y minapronet.json HTTP 404 (jsDelivr también 404); minapronet.site con firma válida v88 → `update_required` |
| Archivo `.mina` | sintético verificado, cableado en staging | round-trip + sobre anidado abierto + sellado reportado; **falta muestra real exportada** |
| Texto | no existe esquema propio | manifiesto+DEX sin esquema; enlaces V2Ray estándar |
| Nube (clave 27) | método verificado, sin clave real | clave inventada → `CLOUD_KEY_NOT_FOUND` (404) revalidado; falta clave real |

Parcial honesto: la tarjeta viva es solo servidores públicos;
MinaConfig sigue sin datos hasta que el vendedor restaure el
updater o sirva config para v88+.

Tests: self-tests 21+12 checks OK; `tests.test_minapronet_vpn` 5/5;
bridge supplied y engine en árbol de prueba (ver RESULTADO.md).
