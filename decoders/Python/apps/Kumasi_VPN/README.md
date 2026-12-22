# Kumasi VPN 205.0.0

Decoder stdlib (`kumasi_vpn.py`): catálogo vivo CONNECTED y archivo `.kmv`.

- Catálogo: GET al `url_updater` (GitHub raw, sin auth) → Base64 → XXTEA
  variante `g92` (clave Tekidoer truncada a 16 B, delta no estándar) →
  JSON; escaneo recursivo genérico abre todos los campos XOR UTF-16
  (`po1`); se retiran `url_updater` e IDs de anuncios del resultado.
- Vivo verificado 2026-12-22: v1.7, 12 servidores, 152 tweaks, 1513
  hojas, 975 cadenas no vacías, 775 abiertas por XOR, 0 sellados.
- `.kmv`: Base64 del JSON `KUMASI_CONFIG` con cada byte −18; campos
  internos doble-Base64 y `Server` JSON anidado con XOR. Caducidad,
  DeviceID y contraseña son chequeos del cliente; todo abre offline.
  Muestra real `.kmv` pendiente (sintético verificado).
- Texto/QR: el QR lleva el mismo payload sin prefijo; no se registra
  prefijo de texto. Nube: exporta los mismos bytes a Firebase Storage
  como `<clave 27>.kmv`; no conectada sin una Config Key real.
