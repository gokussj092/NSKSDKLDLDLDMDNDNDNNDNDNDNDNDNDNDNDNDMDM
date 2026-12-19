# OSP Tunnel 3.7 (37) — revalidación 2026-12-18

El APKS recibido (`OSP_TUNNEL_3.7_15_jmxm.apks`) es el mismo build
ya integrado (`xyz.osptunnel.org`, versionCode 37, versionName 3.7,
manifest binario; el `_15` del nombre no es el versionCode):
repetición de versión, no actualización ni app nueva. Tarjeta
`osp-tunnel` CONNECTED, `.osp`, `osptunnel://`/`osp://` y supplied
ya existían; sin cambio de conteos (184 apps / 329 formatos / 108
supplied sobre CAT 144).

Evidencia en el binario recibido: seed/salt/IV en `libovpn3.so`
arm64 en 0x27eb08 / 0x27eae8 / 0x27eb28 (sin rotación);
`RenzUtils.decrypt/encrypt` nativos; icono `res/i/c_.png` 512x512
byte-idéntico al integrado (SHA-256 `26404962...2275`). Sin
intent-filter de esquema/extensión en el manifest: la importación
de texto es por pegado. Sin ruta cloud de configs que conectar
(Firebase es mensajería; el pastebin de recursos es de la base
OpenVPN/v2rayNG, no el catálogo OSP).

Método sin cambio (3 modos RENZ), con refresco del decoder:
escaneo genérico recursivo por forma de sobre (sin whitelist),
sellado codificado + `decryptionStatus` (antes `None`), resultado
solo-datos sin quitar campos (el catálogo no trae claves de
API/descarga).

HMAC: no se observó HMAC separado; integridad por padding
PKCS#7/XXTEA de cada sobre. Transporte: HTTPS GET fijo sin auth
ni cookies, UA Dalvik. Autenticación de conexión VPN: no
investigada en esta revalidación (método existente).
