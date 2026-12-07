# ANALYSIS — LONGX2 VPN 4.1 (`com.long2x.vpn`, code 25)

- **App:** LONGX2 VPN 4.1 (versionCode 25). Scripts supplied by the
  owner (canonical copies of the 3 files Pedro sent:
  `fuji_envelope.py`, `file_decoder.py`, `catalog.py`).
- **Fecha:** 2026-12-06 (dossier e integración, CAT 107).
- **Alcance:** archivos `.fj` + texto `longx2://` SOLO. Sin
  catálogo en vivo (muerto). Sin push, sin despliegue desde este
  trabajo.
- **Veredicto: COMPLETO para el alcance. Texto `longx2://`
  VERIFIED_REAL (link real del propietario), `.fj` VERIFIED_REAL
  (3 archivos reales del historial de git), catálogo en vivo
  MUERTO (repo vacío desde 2026-09-04) y por tanto NO registrado.**

> El sobre "Fuji" es una sola familia con tres descriptores
> (FJC1 texto, FJF1 archivo, FUJI catálogo): KDF SHA-256
> (secret ∥ keyInfo ∥ salt) iterada, MAC SHA-256
> (key ∥ tagInfo ∥ salt ∥ ct)[:tagLen] verificada ANTES de
> descifrar, keystream de bloques contadores SHA-256, sobre =
> magic(4) ∥ version(1) ∥ flags(1) ∥ salt ∥ tag ∥ ct; flags bit0
> = DEFLATE zlib crudo.

## 1. Texto `longx2://` — VERIFIED_REAL

- **Descriptor FJC1** (salt 12, tag 12, iters 16000). Un link real
  suministrado por el propietario descifra y el MAC verifica:
  perfil SSH `꧁༒☬ APPLE-GREEN ☬༒꧂`, host 162.159.140.159:80,
  usuario freevpn.us-Longnick, payload websocket vs
  ssh-sg-2.vpnv.cc, Host official.maya.ph.
- `file_decoder.decode_text()` es el adapter del text-bridge
  (devuelve None ante sobre manipulado, nunca excepción).

## 2. Archivos `.fj` — VERIFIED_REAL

- **Descriptor FJF1** (salt 24, tag 32, iters 24000). 3 archivos
  reales del historial público del repo de catálogo (trojan/vmess/
  wireguard SG) descifran y sus MAC verifican (host
  natsukawa.fujivpn.site:443). Los otros 5 archivos de ese árbol
  (dito/unli-social, openvpn-direct, shadowsocks, unli-social,
  vless) no se probaron; mismo sobre, mismo decoder.
- Un `.fj` contiene el sobre binario crudo o el mismo cuerpo de
  text-share que un link. Sin `.sks`.

## 3. Catálogo en vivo — MUERTO, NO REGISTRADO

- El repo público `hahacrunchyrollls/fujivpn` está vacío desde
  2026-09-04 (serie de commits "Delete ...fj"); jsDelivr confirma
  0 archivos en main.
- `catalog.py` documenta los endpoints observados (raw / jsDelivr /
  contents / trees, ramas main/master, `User-Agent:
  LONG2X-VPN-Android`, sin auth) y descifra un blob FUJI
  suministrado FUERA DE BANDA, sin hacer fetch jamás. Sin entrada
  de broker, sin entrada de bridge, sin tarjeta de catálogo.
- **Descriptor FUJI** (salt 16, tag 16, iters 10000):
  OBSERVED_FROM_CODE — sin muestra real de catálogo. Si el repo se
  repuebla o se suministra un blob, `catalog.decode_catalog()` lo
  abre.

## 4. Icono — MISSING

No se entregó PNG con los scripts y no se encontró icono usable
en Google Play para `com.long2x.vpn` (búsqueda 2026-12-06: no
surge listing de Play). No se inventó ninguno; el proveedor no
tiene tarjeta de catálogo, así que no se requiere icono de
servidor.

## 5. Relación con Fuji VPN (`com.fujivpn.hahaha`)

Misma familia / backend: mismo repo de catálogo, mismo dominio
`natsukawa.fujivpn.site`, mismo formato Fuji. El trabajo de Fuji
VPN quedó bloqueado 2026-11-17 por falta del APK 8.6; puede
retomarse con estos mismos decoders cuando llegue el APK (solo
hay que confirmar las constantes).

## 6. HMAC / autenticación de conexión

- **El MAC del sobre Fuji** es SHA-256(key ∥ tagInfo ∥ salt ∥ ct)
  [:tagLen], verificado ANTES de descifrar, con la clave
  derivada de un `secret` ESTÁTICO compilado en la app. El MAC
  da integridad / evidencia de manipulación del share SOLAMENTE.
- **NO es autenticación de conexión:** cualquiera con la app puede
  forjar un sobre válido, porque el secreto es estático y público
  en el código. No es un secreto por usuario ni por dispositivo.
- **Conexión:** no se intentó ningún login ni conexión VPN en
  vivo; el alcance cubre solo archivos y texto.
- **Integridad del material:** los 3 `.fj` reales y el link real
  verifican su MAC (eso es lo que los hace VERIFIED_REAL). El
  catálogo FUJI no tiene muestra real.
- **Nota:** la mera presencia del MAC no demuestra autenticación
  de conexión. Estado cubre solo el material revisado.
