# MinaProNet 88.0.0 (vpn.minapronet.com.eg, code 88)

Revalidación 2026-12-18: repetición exacta de la build ya integrada
(los dos `.apks` recibidos son idénticos por dentro). Sin push, sin
deploy, sin bump de CAT en este staging.

- **Catálogo vivo conectado**: servidores públicos
  `v2ray-verified.json` (JSON plano, GET público): 374 entradas,
  374 online, 39 países (348 ss, 14 vmess, 8 vless, 4 trojan),
  7.106 campos hoja en claro, 0 sellados (200 dos veces,
  249.939 B). `MinaProNet.py:decode_public_servers()`.
- **MinaConfig muerto, no cableado**: updater/emergency/
  `minapronet.json` HTTP 404 y `minapronet.site` responde
  `update_required` para v88 con firma válida. El método k() de dos
  etapas sigue en el decoder por si el vendedor lo restaura.
- **Archivo `.mina`**: `MinaProNet_archivos.py:decode()` (nuevo,
  entrada para supplied_bridge) abre el ConfigCustom completo;
  escaneo genérico recursivo de sobres k() anidados sin whitelist,
  solo-datos (fuera IDs de anuncios y APIs de descarga), sellado
  futuro reportado en `decryptionStatus`. Sintético verificado;
  falta muestra real exportada. La ruta legacy C0 queda de fallback.
- **Texto**: sin esquema propio; nada que registrar.
- **Nube**: clave de 27 caracteres (Firebase Storage); helpers y
  descarga en el decoder, revalidado con clave inventada (404);
  falta una clave real.
- Play Integrity solo vía Firebase AppCheck; el catálogo público no
  pide token. Pedro no tiene que enviar catálogo por el canal.

Decoder stdlib puro. Self-tests: `MinaProNet.py --self-test`
(21 checks + all_ok), `MinaProNet_archivos.py --self-test`
(12 checks + all_ok).
