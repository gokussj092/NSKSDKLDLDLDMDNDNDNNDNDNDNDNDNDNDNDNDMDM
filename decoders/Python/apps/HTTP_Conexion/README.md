# HTTP Conexión 1.4.6 / build146

Repetición integrada en la misma CAT 169 (sin desplegar). El catálogo
live ya no es el archivo glyph/CBC legado: es `catalog_v3.hxc3`
(raw.githubusercontent.com/soportecrisdev/Gen, mirror jsDelivr),
firmado Ed25519 y sellado AES-256-GCM (PBKDF2 120k + HKDF con
binding/cert). Firebase Remote Config (`ockla_url`/`gretta_pass`) se
sigue resolviendo y hoy `ockla_url` apunta al mismo HXC3; si Firebase
no responde, el broker usa la URL por defecto de la app. Un catálogo
glyph legado seguiría empaquetándose con `gretta_pass`.

El material nativo de `CrisSecNative`/`libcrissec.so` se recuperó
estáticamente y vive solo en el env protegido del servidor
`SPDECODE_HTTP_CONEXION_HXC3_SECRET` (ZIP privado, nunca git/catálogo/
bundle/logs). Sin ese env la tarjeta queda `decodeEnabled=false`
(fail-closed). El broker Node abre el HXC3 y pasa al worker el JSON
exterior abierto; el decoder Python abre la capa GCM/ROT34 por
servidor (la misma del legado; las filas AmneziaWG/Slipstream traen
`ServerIP` en claro y solo ese caso estrecho se acepta en claro).
`codec.run` también acepta HXC3 binario y `HXC3B64:` interno con el
env presente. No hay ruta de archivo/texto/deep-link de usuario ni
cloud por ID: no se inventan formatos.

Verificación real 2026-12-24: catálogo v157 idéntico al
`assets/base_v3.hxc3` del APK, 308 servidores, 14.178 hojas, 3.223
campos GCM abiertos + 2 `ServerIP` en claro, 0 sellados. Icono sin
cambio (mismo PNG que la tarjeta). Forense: DUDOSA (ver expediente).

[Expediente](../../../../analysis/com.doriaxvpn.unlimited/146/ANALYSIS.md) ·
[histórico 1.2.9](../../../../analysis/com.doriaxvpn.unlimited/129/ANALYSIS.md).
