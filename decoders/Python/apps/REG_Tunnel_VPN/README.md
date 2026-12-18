# REG Tunnel VPN v1.11.27.1 — catálogo vivo y archivos `.reg`

Package `io.isvsoft.pub.regtunnelvpn`, versionCode **102**,
versionName `v1.11.27.1`, minSdk 32. Actualización del build
integrado (v1.9.28.1 / 101): la tarjeta `reg-tunnel` se encendió en
CAT 129 con la clave rotada verificada en vivo sin este APK; este
build confirma en su propio binario lo que CAT 129 infirió de la
familia StrongTeam. No es repetición ni app nueva; sin cambio de
conteos (183 apps / 329 formatos / 107 supplied en CAT 143).

## Método (verificado en este APK)

- Catálogo: `POST https://strongteam.co/api/regtunnelnew/`,
  `Content-Type: application/x-www-form-urlencoded`,
  `User-Agent: Go-http-client/1.1`, cuerpo `hash=xsandokUpdatex`
  (endpoint y body presentes en `libgojni.so` arm64 de este build).
- Sobre: Base64 con una letra marcador en el índice 3; al retirarla,
  `salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt)`,
  clave = Argon2id(password, salt, time=3, memory=1024 KiB,
  threads=1, 32 B).
- Claves de formato rotadas en `.rodata`: viva en 0x36564d
  (`decrypt()`/`Encrypt()`), de campos/archivos en 0x36566d
  (`DO()`/`EO()`); sus valores viven solo en las constantes `KEY_*`
  de los scripts. La pareja pre-rotación ya no está en el binario y
  queda solo como fallback (memory=8192 KiB) para catálogos, assets
  y archivos viejos.
- Campos internos: sobres EO con la clave de campos. Escaneo
  **genérico recursivo** (sin whitelist de nombres): todo valor con
  forma de sobre se intenta abrir, ninguna clave se descarta, y lo
  sellado queda tal cual y se reporta en `decryptionStatus`.
  Parecidos planos excluidos con evidencia de este build:
  `SlowDNSKey` hex de 64 caracteres y tokens `V2rayUUID` de 38/76.
  El JSON de resultado lleva solo datos.

## Evidencia (2026-12-18)

- Vivo: HTTP 200, 588,909 B, SHA-256
  `fd253a1743b65c735f446e5df57a5201df0e01522aa2775f47b030ac58635885`
  (dos descargas idénticas), Version **3.96** (antes 3.95),
  **22 servidores / 573 redes**, **172/175 campos abiertos**; los
  únicos 3 sellados son la plantilla `Networks[0]`
  (Payload/SNI/V2rayConfig, compartida con AT NET/RNV; no autentican
  con ninguna clave conocida) y se reportan en `decryptionStatus`.
  Parcial honesto por esa plantilla, igual que en CAT 129.
- Asset build 102 `assets/configfile.json`: 566,352 B, SHA-256
  `7175cecf8fa92bf8b89708f1d87c897c4d0f752b3b60e466eae01226c9c1d8c9`,
  Version **3.62**, **24/566**, abre con la clave de campos, mismos
  3 plantilla sellados reportados. Sustituye al asset viejo
  (Version 1.01) que seguía en el repo.
- Icono: mismo arte que el integrado (512px, otro recorte); se
  conserva el integrado.

## Rutas

- **Archivo**: `.reg` (`application/x-reg` en el manifiesto), mismo
  sobre que el asset; sintético verificado con campos internos
  abiertos; **falta muestra real exportada**.
- **Texto**: sin esquema propio (núcleo v2rayng genérico);
  `textPrefixes: []` se mantiene.
- **Nube/catálogo vivo**: tarjeta existente `reg-tunnel` CONNECTED,
  sin cambio de endpoint ni de broker.

## Archivos

| Archivo | Descripción |
|---|---|
| `REG_Tunnel_VPN.py` | Catálogo (stdlib puro; `--url`/`--file`/`--stdin`/`--self-test`) |
| `REG_Tunnel_VPN_archivos.py` | Archivos `.reg` (mismo sobre; campos internos abiertos) |
| `configfile.json` | Asset build 102 (Version 3.62, 24/566) |
| `catalog_sample.b64` | Cuerpo vivo viejo guardado (sin cambios) |
| `manifest.json` | Registro build 102 |
| `README.md` | Este archivo |
