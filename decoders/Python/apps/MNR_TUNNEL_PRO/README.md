# MNR TUNNEL PRO 3.2 — catálogo vivo + archivo importado

- **App:** MNR TUNNEL PRO, paquete `com.mnrtunnel.udp`, versionName
  `3.2`, versionCode 36. APKS `MNR_TUNNEL_PRO_3.2_36_312m.apks`
  (base + splits arm64/es/xhdpi). App **nueva** en CAT 143: sin
  tarjeta, supplied, icono ni decoder previos. No confundir con la
  hermana MNR TUNNEL PLUS (`com.hamo.vpn`, `.stp`,
  `mnrtunneludp://`), otro paquete y otro método.
- **Catálogo vivo (CONNECTED, completo):** GET fijo en
  `OpenVPNClient.onResume` →
  `https://raw.githubusercontent.com/buttacuore2025/up/refs/heads/main/mnrprojson`
  (mismo repo del vendedor que el `plusfast` de PLUS). Verificado
  2026-12-18 dos veces: HTTP 200, 406,188 B, mismo SHA-256.
  Version **62.00**, **17 Servers**, **30 HTTPNetworks + 83
  SSLNetworks**, **317/317 campos abiertos, 0 sellados**.
- **Catálogo seed:** `assets/mtkConfig.zip` → `mtk.hs`, Version
  **50.57**, 5 Servers, 4+4 redes, 48/48 campos, 0 sellados.
- **Método (uno solo para todo):** sobre `FileUtils.e` =
  Base64 → XXTEA (delta 772515655, clave bytes `4669`, palabras LE,
  palabra de longitud final, rondas `6 + 52 // n` — el conteo de la
  app; los campos cortos no abren con `6 + 52 // (n + 1)`) →
  desplazamiento −9338 por unidad UTF-16. El documento exterior y
  cada campo interno usan el mismo sobre. Escaneo genérico
  recursivo sobre todas las cadenas, sin whitelist, nada se quita;
  un campo sellado quedaría codificado con `decryptionStatus`.
  Los parecidos planos (`true`, `8080`, `ovpn`, `aaaa`) son más
  cortos que cualquier sobre real (mínimo 12 caracteres Base64) y
  quedan intactos.
- **Resultado solo datos:** fuera `config_url`, `account_api`,
  `cloud_get_api`, `cloud_post_api`. Los dos primeros descifran al
  marcador `url` y los de nube vienen vacíos en seed y vivo: no hay
  ruta cloud que conectar.
- **Archivo:** la app importa cualquier archivo elegido (sin
  sufijo de exportación declarado ni esquema propio), lo lee como
  texto (`FileUtils.d`) y aplica `FileUtils.e`: el mismo sobre del
  catálogo. `MNR_TUNNEL_PRO_archivos.py` lo decodifica; no se
  registra sufijo (`.hs` ya es de RH Tunnel Lite). Falta muestra
  real exportada/importada de un teléfono; verificado sintético
  con el par hide/show real + el seed real.
- **Texto/nube:** sin esquema propio registrable (solo los
  genéricos del núcleo v2ray incluido). Sin ruta cloud.
- **Uso:**
  `python MNR_TUNNEL_PRO.py --self-test`,
  `python MNR_TUNNEL_PRO.py --url`,
  `python MNR_TUNNEL_PRO.py --file mtk.hs`,
  `python MNR_TUNNEL_PRO_archivos.py config.txt`.
  Stdlib puro, Python ≥ 3.10.
- **Expediente:** `analysis/com.mnrtunnel.udp/36/`.
