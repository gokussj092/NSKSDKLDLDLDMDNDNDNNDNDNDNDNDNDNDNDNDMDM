# APK del bot → link de descarga temporal

Ruta exclusiva, separada de los métodos de aplicaciones/análisis existentes:

```
https://spdecode.xyz/apk-descarga/<token>
```

## Cómo funciona

1. Pedro (solo su ID de Telegram, chat privado) envía un `.apk` al bot de Telegram.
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

Límites y validación: solo el ID del propietario en chat privado (otros admins no), solo APK reales (ZIP con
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


## APKs de más de 20 MB: servidor local de Bot API

La Bot API en la nube limita la descarga del bot a 20 MB. Con un servidor
local `telegram-bot-api --local` en el mismo VPS, `getFile` descarga sin ese
límite (el tope de SP-DECODE sigue siendo 150 MB) y devuelve la ruta absoluta
en disco; el bot la copia en streaming, sin cargarla en RAM. Ojo: esa ruta es
la de dentro del contenedor (`/var/lib/telegram-bot-api/...`); el bot corre
en el host y la traduce al montaje `/opt/spdecode/telegram-bot-api`
(`SPDECODE_TELEGRAM_BOT_API_DIR` si se cambia el montaje en compose) antes de
abrirla. Sin esa traducción el archivo «no existe» en el host y los APK
grandes se rechazaban como no válidos (corregido el 2026-12-15).

Requisitos y despliegue (solo con autorización, en ventana tranquila):

1. `api_id` y `api_hash` propios desde my.telegram.org → API development
   tools (credenciales de la cuenta de Pedro, no del bot; nunca en el repo).
2. En el entorno protegido del VPS: `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`
   y `SPDECODE_TELEGRAM_API_BASE_URL=http://127.0.0.1:8081`.
3. Crear `/opt/spdecode/telegram-bot-api` (el servidor guarda ahí los
   archivos descargados; vigilar disco: la VPS iba al 72 % y cada APK deja
   copia hasta limpiarla) y arrancar:
   `docker compose --profile telegram-local up -d telegram-bot-api`
   (escucha solo en 127.0.0.1:8081; nunca exponerlo: las peticiones llevan
   el token del bot en la URL).
4. Una sola vez, antes de cambiar: llamar `logOut` en la Bot API de la nube
   y reiniciar el bot ya apuntando al servidor local. Tras `logOut` no se
   puede volver a la nube durante ~10 minutos; planear la ventana.
5. Limpieza periódica de archivos viejos en el directorio del servidor
   local (no se borran solos) y actualizar la imagen de vez en cuando.

Recursos estimados en la VPS de 12 GB: contenedor limitado a 512 MB RAM y
1 CPU; el coste real es disco (APK descargado + copia en apk-descarga) y
ancho de banda. Sin servidor local, todo sigue igual hasta 20 MB.

## Restaurar sin bajar servicios

Nunca `docker compose down` para este perfil: baja también web, redis y
worker. Para (re)crear solo el servidor local y restaurar el stack:

```bash
docker compose --project-name spdecode --env-file /etc/spdecode/cloud.env -f /opt/spdecode/repo/cloud/compose.yaml up -d
docker compose --project-name spdecode --env-file /etc/spdecode/cloud.env -f /opt/spdecode/repo/cloud/compose.yaml --profile telegram-local up -d telegram-bot-api
systemctl restart spdecode-telegram
```
