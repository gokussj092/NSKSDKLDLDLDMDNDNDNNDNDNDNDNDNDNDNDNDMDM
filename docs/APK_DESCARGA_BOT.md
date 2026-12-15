# APK del bot → link de descarga temporal

Ruta exclusiva, separada de los métodos de aplicaciones/análisis existentes:

```
https://spdecode.xyz/apk-descarga/<token>
```

## Cómo funciona

1. Un administrador envía un `.apk` al bot de Telegram.
2. El bot lo guarda en el servidor bajo un token aleatorio de 256 bits
   (`<token>.apk` + `<token>.json` en el directorio de descargas) y responde
   con el link.
3. Quien tenga el link descarga el APK directo, sin cuenta. No hay listado:
   solo un token exacto resuelve; cualquier otra cosa es 404.
4. El link expira a los **7 días** (`runtime.apk_download_ttl_days`, 1–30).
   Al expirar, la ruta responde 410 y el bot borra los archivos expirados en
   la siguiente subida/regeneración.
5. `/link` regenera: respondiendo a un mensaje con APK lo guarda de nuevo
   bajo un token fresco; solo, reemite el último link de ese chat y el token
   anterior deja de funcionar al instante.

Límites y validación: solo administradores, solo APK reales (ZIP con
`AndroidManifest.xml`), máximo **150 MB** (el límite existente de análisis).
Ojo: la Bot API estándar de Telegram solo deja al bot descargar archivos de
hasta 20 MB; APKs mayores requieren un Bot API server local.

## Despliegue (bot y web en el mismo host)

El bot escribe un directorio del host y el contenedor web lo monta en solo
lectura. Antes de desplegar:

```bash
sudo mkdir -p /opt/spdecode/apk-descarga
sudo chown <usuario-del-bot> /opt/spdecode/apk-descarga
sudo chmod 755 /opt/spdecode/apk-descarga
```

- Bot: `SPDECODE_APK_DOWNLOAD_DIR=/opt/spdecode/apk-descarga` en su entorno,
  o `runtime.apk_download_dir` en `config.json`. Opcional:
  `SPDECODE_APK_DOWNLOAD_BASE_URL` (defecto `https://spdecode.xyz`).
- Web: `cloud/compose.yaml` ya monta
  `${SPDECODE_APK_DOWNLOAD_DIR:-/opt/spdecode/apk-descarga}` en
  `/app/apk-descarga:ro` y fija `SPDECODE_APK_DOWNLOAD_ROOT`.
- Nginx: regenerar con `cloud/infra/vps/nginx-config.py`; el host público
  gana `location ^~ /apk-descarga/` con `access_log off` (el token es la
  credencial y no debe quedar en logs) y timeouts largos para APKs grandes.
