# IRFAN VPN V3 — decoder (revalidación 2026-12-18)

Paquete `com.jxgtm.stronghold`, versionCode 7, versionName `Irfan V3`.
El APKS recibido se llama `IRFAN_VPN_Irfan_V3_15_e6gk.apks`, pero el
manifiesto sigue en code 7: es la misma versión ya integrada en CAT 100
(2026-11-25), no una versión nueva. Sin push: esto es staging.

## Método

- Sobre: `base64(salt16 | nonce12 | ct+tag)`, clave Argon2id
  (t=3, m=8192 KiB, p=1, 32 B), AES-256-GCM con AAD = salt.
- Dos contraseñas del método (en `libgojni.so`, sin rotación):
  I para campos y config incluido, II para catálogo vivo y `.irfan`.
- Catálogo vivo: `GET https://strongteam.co/api/irfan/irfan1.txt`
  con `User-Agent: IRFAN VPN` (misma URL/UA en el binario nuevo).
- Archivo `.irfan` (`application/x-irfan`): sobre externo II +
  campos internos I. **Corrección de este staging:** el decoder
  previo solo abría el sobre externo; ahora descifra también los
  campos internos recursivamente (literales intactos).
- Texto: sin esquema propio; importación v2rayNG estándar
  (vmess/vless/trojan/ss/socks/wireguard/hysteria2/hy2), ya genérica.

## Verificación 2026-12-18

- Vivo: Version 2.8, 3 servidores, 63 networks, cuerpo 83,752 B.
  Campos: 1,140 strings = 348 sobres descifrados (348/348) + 650
  literales + 142 vacíos; 323 hojas no-string; **0 sellados**.
  53/63 networks llevan 6 campos cifrados; 10 van en claro tras el
  sobre externo; los 3 servidores llevan 10 campos cifrados.
  `SlowDNSKey` descifrado (64 chars base64) es la clave en claro.
- Incluido `assets/configfile.json`: Version 1.01, 1 servidor,
  66 networks, 22/22 sobres de campo abiertos, 0 sellados.
- `.irfan`: VERIFIED_SYNTHETIC (round-trip con campos internos);
  sigue faltando una muestra real exportada.
- Tests: `tests/test_irfan_vpn.py` (4 tests, fixtures sintéticos).
- Icono: original `res/drawable/icon.png` 512×512 → 192×192 en
  `cloud/web/public/server-vpn-icons/irfan-vpn.png` (circular,
  transparente; difiere del actual en repo, con fondo blanco).
