# Ac Tunnel Pro 1.6

Paquete `xyz.actunnel.pro`, versionCode **16**. App **nueva y distinta**
de AC TUNNEL VPN (`com.boss.actunnelvpn`, tarjeta `ac-tunnel-vpn` con
vivo HTTP 404, no tocada): paquete, nombre, icono y endpoint propios.
Comparte con ella el material criptográfico nativo (seed/salt/IV
byte-idénticos en `libovpn3.so` arm64) y el seed incluido
`res/aa/e.js`.

## Uso

Solo stdlib (Python ≥ 3.10):

```bash
python3 Ac_Tunnel_Pro.py --self-test
python3 Ac_Tunnel_Pro.py --out catalogo.json
python3 Ac_Tunnel_Pro.py --body actualizacion.js --out catalogo.json
python3 Ac_Tunnel_Pro_archivos.py "actunnelpro://<cifrado>"
python3 Ac_Tunnel_Pro_archivos.py actualizacion.rj
```

Sin `--body`, el lector de catálogo descarga el catálogo remoto real
(GET fijo de la app, OkHttp sin auth) e imprime el resumen. El JSON de
resultado es solo datos: el documento no trae APIs de descarga ni IDs
de anuncios y nada se quita.

## Rutas verificadas (2026-12-18)

| Ruta | Estado | Evidencia |
|---|---|---|
| Catálogo vivo | **CONNECTED, completo** | GET original dos veces: HTTP 200, 998.956 B, SHA-256 `b44bb2cd…eeb8a`; Version **23.85**, **18 servidores / 1.241 redes**, escaneo genérico **6.211/6.211 campos, 0 sellados** |
| Catálogo incluido | completo | `res/aa/e.js` Version 1.0, 1/1, 35 hojas, 12/12 campos, 0 sellados |
| Texto `actunnelpro://` | sintético verificado | perfil compartido por portapapeles ("Share Config", con `isSetExpiry`/`Expiry`/`isPinEnabled`/`NetworkPinCode`); **falta enlace real** |
| Archivo `.js`/`.rj` | sintético verificado | la app importa actualizaciones de catálogo solo con esos nombres; sufijos genéricos, **sin sufijo propio registrable**; **falta archivo real** |
| Nube | no existe que conectar | sin esquema de referencia; Firebase solo mensajería |

Sin Play Integrity/AppCheck: el GET anónimo responde completo, así
que no hace falta que Pedro descargue ni envíe el catálogo por el
canal. Icono original `Ac_Tunnel_Pro.png` 240×240
(`base.apk:res/o/cs.png`, `@drawable/ic_app_icon`), SHA-256
`d30218e9…9a72`.

## Cifrado (RenzUtils, 3 modos)

1. **Modo 0** (sobre y la mayoría de campos): Base64 → AES-128-CBC
   (clave SHA-256(seed)[:16], IV fijo) → XXTEA (delta `0x7a56d3e1`) →
   restar 2 a cada byte.
2. **Modo 1** (hosts/payloads/V2Ray): Base64 → Threefish-256 por
   bloques (tweak `(n, 0)`, clave HKDF-SHA256 32 B) → AES-128-CBC
   (clave HKDF 16 B, mismo IV), con reposición del borde 0x00.
3. **Modo 2** (usuario/contraseña): Base64 → XXTEA (clave
   PBKDF2-HMAC-SHA256 100.000 iters) → IV + AES-256-CBC.

Escaneo genérico recursivo sin whitelist: un campo futuro también se
abre, los parecidos planos (hex-64, UUID, puertos) quedan intactos y
un sellado queda codificado y se reporta en `decryptionStatus`
(parcial honesto), nunca se sustituye por `None`.
