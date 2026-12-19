# MAYA TUN PRO — 43.0 (43)

Paquete `maya.tun.udp`, proveedor fijo `maya-tun-pro`. Python
>=3.10, **solo biblioteca estándar** (revalidado 2026-12-18; la
revisión anterior necesitaba `cryptography` y el módulo compartido
`_noobcrypt`). No necesita APK, SO, Android ni cuenta en runtime.

## Estado (revalidación 2026-12-18, repetición)

La misma build 43.0/code 43 ya estaba integrada (tarjeta
`maya-tun-pro`, `.maya`, `maya://`, icono y decoder); conteos sin
cambio. Esta entrega refresca el decoder a stdlib puro, escaneo
genérico recursivo con parcial honesto (`decryptionStatus`),
resultado solo-datos e icono con bytes exactos del APK.

- **Catálogo incluido** (`res/raw/noobdev.js`, 407.368 B, SHA-256
  `4493030c…e05a`): **Version 1.0, 29 servidores / 337 tweaks,
  2.179/2.179 campos abiertos, 0 sellados**.
- **Catálogo vivo muerto**: el endpoint fijo
  `https://jezvpn.xyz/api/app?json=38FD5AC7020E09D8203F` responde
  **HTTP 302 a un video de YouTube** con cualquier User-Agent
  (plano, nombre de la app, Dalvik, okhttp, navegador; verificado
  2026-12-18). El broker rechaza redirecciones, así que la tarjeta
  existente falla honesta en vez de servir el destino; no se crea
  tarjeta nueva. Última verificación viva: 2026-11-22, Version
  1.3.41, 27 servidores / 376 tweaks, 2.449/2.449 campos, 0
  sellados. Si en el teléfono la app sí actualiza servidores, el
  catálogo descargado/local tiene que venir por el canal; si no,
  toca esperar a que el operador reviva el endpoint.
- Sin puerta Play Integrity en la build: la descarga histórica era
  un GET plano sin token; no es un catálogo solo-local gateado, es
  un endpoint caído/redirigido.

## Métodos confirmados

| Entrada | Descifrado | Salida |
| --- | --- | --- |
| Catálogo, sobre exterior (modo 5) | Base64 → AES-256-XTS (tweak = primeros 16 B, CTS), clave de 64 B derivada del `.rodata` de `libovpn3.so` | JSON con `Version`, `Servers`, `Tweaks` |
| Campos internos (modo 0) | AES-256-GCM, Base64(nonce12 + ct + tag16), clave `maya` | Nombres, hosts, credenciales |
| Campos internos (modos 1/4) | AES-256-CBC, Base64(IV16 + ct), PKCS#7 o `\n` final, clave `maya` | Payloads, SNI, CustomProxy |
| Archivos `.maya` | Base64 → AES-256-CBC (IV prefijo) → JSON; campos internos con el mismo escaneo genérico. Adaptador `Maya_Tun_Pro_archivos.py` (override C8, ruta C0 congelada como fallback) | Perfil exportado |
| Enlaces `maya://` (modo 3) | ChaCha20-Poly1305, Base64(nonce12 + ct + tag16), misma clave `maya` → bytes `.maya` → ruta de archivo | Perfil exportado |

Escaneo genérico recursivo sin whitelist: todo string con forma de
sobre NoobCrypt en cualquier nivel se abre (un campo futuro
también); un candidato que no abre queda codificado y se reporta
en `decryptionStatus`. Resultado solo-datos: se retiran
`DefUpdateURL`, `updater` y los IDs de anuncios (`Banner_ID`,
`Interstitial_ID`, `RewardAd_ID`, `RewardInter_ID`, `AppOpenAd`);
todo lo demás se conserva en orden, con vacíos, nulos y tipos
desconocidos.

**Estos formatos no autentican criptográficamente el sobre
exterior.** Padding, longitud y estructura validan el formato, no
su autenticidad. Si falla el sobre o faltan `Servers`/`Tweaks`, el
lector rechaza el catálogo completo. HMAC de autenticación de
conexión: `NOT_OBSERVED`.

## Uso

```bash
python server_catalog_decoder.py --download   # hoy: 302, falla honesto
python server_catalog_decoder.py copia-catalogo.txt
python server_catalog_decoder.py --stdin < copia-catalogo.txt
python Maya_Tun_Pro_archivos.py perfil.maya
python codec.py            # self-test sintético
python Maya_Tun_Pro_archivos.py --self-test
```

No se aportó una exportación real `.maya` ni un enlace `maya://`
real: ambas rutas están verificadas con fixtures sintéticos
(`VERIFIED_SYNTHETIC`). Icono: `res/mipmap-xxxhdpi-v4/ic_launcher.png`
192×192, bytes exactos del APK (sustituye el 512×512 remuestreado
anterior). Dossier: `analysis/maya.tun.udp/43/` y [pruebas](TESTING.md).
