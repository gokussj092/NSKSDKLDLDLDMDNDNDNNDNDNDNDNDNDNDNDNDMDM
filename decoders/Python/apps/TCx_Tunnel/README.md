# TCx Tunnel Plus 1.0.15

Package `org.tcx.tunnel.plus`, versionCode 115. Revalidado el
2026-12-18 contra el APKS recibido de Play
(`TCx_Tunnel_Plus_1.0.15_19_dr3r.apks`, base + splits
arm64/es/xhdpi): es **repetición** del build ya integrado (el `_19`
del nombre no es el versionCode; misma firma/semilla, intent-filter
`.tcx`, strings `classes5.dex`/`a.rlb`/`custom_payload`, sin asset
de catálogo). Parcial honesto: archivo/texto sintéticos verificados,
catálogo vivo muerto, falta muestra real.

## Archivos

| Archivo | Descripción |
|---|---|
| `TCx_Tunnel.py` | Catálogo: GET plano + descifrado modo-0 completo (sobre y campos internos, escaneo genérico recursivo con `decode_fields`/conteos). |
| `TCx_Tunnel_archivos.py` | Archivos `.tcx`, texto `tcxtunnelplus://` y `custom_payload.json` (mismo modo-0 + campos internos). |
| `TCx_Tunnel.png` | Icono (mismo arte que `res/i/c8.png` 240×240 de esta build y que el icono ya integrado). |
| `manifest.json` | Identidad/estado: FILE_ONLY, vivo 404, muestra real pendiente. |

Python 3.10+, solo biblioteca estándar (AES-128-CBC + XXTEA puros).

## Método (RENZ / 7NET, modo 0)

```
Body = Base64( XXTEA( AES-128-CBC( JSON ) ) )
semilla = SHA-256 hex (minúsculas) del certificado de firma del APK
AES key = SHA-256(semilla)[:16], IV = 16 ceros, PKCS#7
XXTEA delta 0x9E3779B9, palabra de longitud final
```

Cada campo string del JSON va cifrado igual. El escaneo es genérico
recursivo sobre todo el documento (sin whitelist): un valor con forma
Base64 solo abre si validan palabra de longitud XXTEA, padding AES y
UTF-8 imprimible estricto, así los parecidos planos (hex-64, UUID,
palabras, URLs) no se manglan ni se reportan sellados. Lo que no abre
queda codificado y contado en `decryptionStatus`. El JSON de
resultado es solo datos (fuera claves de API de descarga e IDs de
anuncios; todo lo demás se conserva).

## Rutas

- **Archivo `.tcx`**: texto `tcxtunnelplus://<modo-0 del JSON de
  perfil>`; intent-filter `file` `.*\.tcx` + `content` en
  `TCxTunnelPlusMain`. Sintético verificado (round-trip exacto);
  **falta muestra real exportada**. `custom_payload.json` en disco es
  el cifrado pelado (sin prefijo) de un array de perfiles.
- **Texto `tcxtunnelplus://`**: importación por pegado dentro de la
  app; sin intent-filter para el esquema. Sintético verificado;
  falta enlace real.
- **Nube**: no existe share por código/cuenta; lo único remoto es el
  catálogo público de abajo.
- **Catálogo vivo: muerto.** GET plano (Volley, sin cabeceras propias)
  a `https://raw.githubusercontent.com/maunadonis/aug16/refs/heads/main/aug16`
  → **HTTP 404 (14 B)**, verificado el 2026-11-14 y otra vez el
  2026-12-18 (dos descargas + CLI del decoder, exit 2). Sin
  Version/servidores/redes vivos que reportar; supplied sigue
  `FILE_ONLY`, sin tarjeta, hasta que responda 200. Sin asset de
  catálogo en el APK (assets: `v2ray_config.json`, geoip/geosite,
  flags, `custom_routing_*`).

## Pendiente

- Muestra `.tcx` real exportada o enlace `tcxtunnelplus://` real.
- Que el desarrollador republique el catálogo (repo eliminado).
