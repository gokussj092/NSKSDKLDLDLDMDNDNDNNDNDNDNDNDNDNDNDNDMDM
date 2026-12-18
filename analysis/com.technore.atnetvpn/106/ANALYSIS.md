# AT NET VPN v1.11.27.1 (106) — clave rotada

Método recuperado del núcleo Go (`libgojni.so`, AndroidLibXrayLite
CU/decrypt/DO) del APK del lote y verificado contra el catálogo en
vivo. POST a `api/atnetvpnnew/` con un campo de formulario; cuerpo
Base64 con carácter marcador en el índice 3; sobre Argon2id
(time=3, memory=1024 KiB) + AES-256-GCM (AAD=salt). K1 rotada abre el
catálogo; K2 rotada abre asset, archivos `.atnet` y campos internos
de Servers/Networks. La pareja pre-rotación (memory=8192 KiB) queda
como fallback. RNV Tunnel VPN comparte familia: `api/rnvtunnelnew/`,
mismo método, catálogo 4.32 verificado en vivo.

HMAC: no se observó HMAC separado; la autenticación de integridad es
el tag GCM del sobre externo y de cada campo interno. Transporte:
HTTPS con campo hash, sin auth ni cookies. Autenticación al conectar
la VPN: no evaluada en este lote.
