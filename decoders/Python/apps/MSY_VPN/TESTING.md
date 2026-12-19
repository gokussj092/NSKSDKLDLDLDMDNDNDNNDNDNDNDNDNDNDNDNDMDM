# TESTING — MSY VPN LITE 11.4.6 (build 156)

Verificado 2026-12-18 (staging, sin push ni despliegue; base
CAT 145, 184 apps / 329 formatos / 108 supplied, sin cambio de
conteos):

- Asset `res/raw/servers.bin` (3,805 B): descifra con la clave
  vigente, catálogo v70, 1 servidor / 21 configs, 173/173 campos,
  0 sellados.
- Vivo: dos GET a `http://servers.jk5.fun/servers.json`, HTTP 200,
  3,736 B, `application/octet-stream`; el nonce GCM rota por
  respuesta y el JSON descifrado es idéntico: v97, app 157/11.4.7,
  2 servidores / 19 configs, 191/191 campos, 0 sellados. La config
  `udpx` (transporte más nuevo que el APK 156) se preserva; con el
  decoder anterior se descartaba (18/19).
- `msyvpn.py --self-test`: OK (blob, catálogo sintético, export/
  import, community blob, preservación verbatim de transporte y
  claves nuevas).
- `tests/test_msy_vpn.py`: ver expediente
  `analysis/com.msyvpn.lite/156/`.

Pendiente: nada de muestra real (no hay ruta de archivo/texto que
muestrear); la nube de comunidad exige cuenta de dispositivo.
