# MAYA TUN PRO — pruebas

## Python (solo biblioteca estándar)

```bash
python3 -m unittest tests.test_mayatun -v
python3 decoders/Python/apps/Maya_Tun_Pro/codec.py
python3 decoders/Python/apps/Maya_Tun_Pro/Maya_Tun_Pro_archivos.py --self-test
```

`tests/test_mayatun.py` construye fixtures sintéticos con los
generadores inversos del propio `codec.py` (XTS para el sobre
exterior, GCM/CBC para campos, ChaCha20-Poly1305 para `maya://`) y
comprueba: catálogo sintético completo por codec y CLI `--stdin`
(campo futuro CBC abre, hex-64 plano intacto, `DefUpdateURL`/
`Banner_ID`/`updater` retirados), fixture dorado
(`tests/golden/mayatun_catalog_vectors.json`, sin `DefUpdateURL` en
el esperado por la regla solo-datos), campo sellado conservado y
reportado en `decryptionStatus`, ruta `.maya` sintética por el
adaptador y por stdin, round-trip `maya://` (incl. esquema en
mayúsculas y rechazo de manipulados), rechazo de vacío/HTML/
truncado/clave XTS equivocada/`Servers` o `Tweaks` ausentes y de
redirecciones en la descarga, y manifest/icono/registros
(334 formatos / 124 texto / 112 supplied, sin cambio).

Verificación con datos reales de la build (no guardados en Git):
catálogo incluido `res/raw/noobdev.js` → Version 1.0, 29/337,
2.179/2.179 campos, 0 sellados (~12 s en esta VM, límite del
worker de catálogos 120 s). Endpoint vivo 2026-12-18: HTTP 302 a
YouTube con cualquier User-Agent; no se afirma vivo.

## Node

```bash
cd cloud/web && npm test -- tests/mayatun-remote.test.mjs
```

Sin cambios en el broker/gateway: la tarjeta `maya-tun-pro` ya
existía y el fixture dorado actualizado sigue cumpliendo el
contrato (Version/Servers/Tweaks completos).

## Pendiente

- Muestra `.maya` real y enlace `maya://` real.
- Catálogo vivo: endpoint redirigido a YouTube desde 2026-12-18;
  si la app actualiza en el teléfono, enviar el catálogo
  descargado/local por el canal.
