# ANALYSIS — STLRAY 1.1.47 (`com.stlray.thvpn`, code 47)

- Fecha: 2026-12-20. CAT 164, misma tanda, SIN desplegar, sin push.
- Base remota: `6674a67caf6e5656d38b54775149b886c092d0c2`.
- Identidad: ACTUALIZACIÓN de la tarjeta existente `stlray-vpn`
  (integrada 1.1.36/code 36, expediente `../36/`). No es app nueva
  ni repetición; conteos sin cambio (212/348/135/151).
- base.apk SHA-256 `1f6a692f5e74a69e1145fb15cce79d4351bd781d51a32dd79e67f431b1cb67e2`;
  split arm64 SHA-256 `6034e709f19bb005a74fec2c27f9186873bcab30b14766c74c852b75ea87e991` (incluye `libnetcodec.so`,
  `libstlraytcore.so`, `libstlovpn.so`).

## Veredicto: PARCIAL HONESTO (Parcial), vivo NO verificado

- La fuente viva de 1.1.36 (THAIVPN2, config/modes/policy,
  rev 150086, 76 servidores) ahora responde **HTTP 410 Gone**.
- La build 47 sella el catálogo nuevo tras identidad de
  dispositivo en código nativo (`libnetcodec.so`); no se
  reprodujo fuera del teléfono y no se finge catálogo vivo.
- La tarjeta entra en `PARTIAL_CATALOG_IDS`: la app la etiqueta
  **(Parcial)**. Sin avisos extra, como manda CAT 163.
- Archivo/texto: codec TVC de 1.1.36 sigue registrado
  (`.sray` y esquemas `sray://` etc., etiquetas a 1.1.47),
  pero sigue VERIFIED_SYNTHETIC: falta muestra real.

## Pendiente de Pedro (teléfono)

1. ZIP de catálogo desde su teléfono (datos de la app 1.1.47).
2. Muestra real exportada `.sray`.
3. Enlace real `sray://`.

Sin eso no se declara vivo completo ni archivo verificado.
