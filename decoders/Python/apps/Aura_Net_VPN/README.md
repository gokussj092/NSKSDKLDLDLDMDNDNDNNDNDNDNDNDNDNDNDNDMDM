# Aura Net VPN — v1.11.06.4 (24)

Paquete `civ.snipher.v2ray`. Actualización de la tarjeta ya existente
`aura-net-vpn` (antes AuraNet_v9/código 19): lector de archivos `.aura`
y catálogo vivo completo de servidores y redes. Sin contraseña del
usuario, root, APK ni SO para descifrar.

## Qué cambió en esta build

- Endpoint vivo rotado: `POST https://strongteam.co/api/auranetv2/`
  con body `hash=xsandokUpdatex`, `User-Agent: Go-http-client/1.1`
  (GET devuelve el HTML del sitio). El endpoint anterior
  (`/api/kidvpn/v4/aurav1.txt`, GET) aún responde pero sirve otro
  catálogo (Version 2.22, 23/688); el de esta build es Version 2.31.
- Claves NO rotadas: EXPORT (Encrypt/decrypt, marcador en índice 3) y
  FIELD (EO/DO, asset y campos internos) son las mismas constantes de
  32 chars de la build 19, verificadas en el `libgojni.so` de esta
  build (.rodata 0x365dfa / 0x365e1a) y abriendo asset + vivo.
- Escaneo de campos genérico recursivo: todas las claves/secciones,
  sin whitelist ni exclusión por longitud más allá del piso de 60
  chars del sobre. Sellados se conservan tal cual y se reportan por
  ubicación (`decryptionStatus`, parcial honesto); en archivo `.aura`
  un campo interno sellado detiene la lectura (sin fallback legacy
  tras autenticar el sobre moderno).

## Catálogos reales comprobados el 18 de diciembre de 2026

| Fuente | Versión | Servidores | Redes | Campos sobre | Abiertos | Sellados |
|---|---|---|---|---|---|---|
| POST `/api/auranetv2/` | 2.31 | 12 | 693 | 510 | 510 | 0 |
| `assets/configfile.json` | 1.01 | 4 | 663 | 40 | 40 | 0 |

Vivo: 695,249 B, sha256
`08e4c06faf7e6ce134367a0285a6d4fd47ab2d46efb6fc801f3119d7812379b3`
(idéntico en dos descargas), sobre EXPORT con marcador en índice 3.
Completo: 510/510 campos abiertos, 0 sellados. Tras decodificar
quedan 12 cadenas largas tipo base64 que no autentican como sobre:
son datos planos dentro de campos ya abiertos (certificados/claves),
no campos sellados.

## Script autónomo

`codec.py` es autocontenido (Python 3.10+, `argon2-cffi`,
`pycryptodome`):

```sh
python aura_net_vpn.py            # POST fijo, guarda aura_net_catalogo.json
python aura_net_vpn.py --summary
python aura_net_vpn.py --input configfile.json --output incluido.json
python aura_net_vpn.py --file perfil.aura --output perfil.json
```

## Archivo / texto / nube

- Archivo: `.aura` (`application/x-aura`, `.*\.aura`), ya registrado;
  export Encrypt con marcador, import decrypt con alternativa DO y
  fallback histórico Ultra/Sandok. Sintético verificado con el método
  real; **falta muestra `.aura` real exportada en teléfono**.
- Texto: sin esquema propio; solo `v2rayng` genérico
  (`install-config`/`install-sub` estándar). Sin registro nuevo.
- Nube: tarjeta `aura-net-vpn` ya existe; solo cambia la fuente del
  broker a POST `/api/auranetv2/`. Sin sufijo, supplied ni app nueva:
  conteos CAT 140 (181/326/103) sin cambio.

Ver [ANALYSIS.md](ANALYSIS.md) y [TESTING.md](TESTING.md).
