# Taj Tunnel Pro TAJ-Build36 — analisis

- Identidad: `com.tajtunnel.pro`, TAJ-Build36/code 36, minSdk 24,
  targetSdk 36. APKS SHA-256 `8e3c52a1cab9f97e3b4f8d3f648a4305b73dd5f5b551acbf32737661a2253c19`; base.apk `9212224bcc059c52f7297d6969cd41d9784fd7bc0ba0106417cdf1eaee3130a1`.
- App NUEVA en CAT 148 (191/336/115/126): sin tarjeta/supplied/
  icono/decoder/`.taj`. Familia rased.vpn (Deobfuscator
  MHRTUNNELVPN, `gremlin.json`, PUtils/libputils).
- Catalogo: `OpenVPNClient.z()` GET gismoplay updater (Volley, sin
  cabeceras extra). Base64 -> XXTEA modificado (delta 0x9e5729b1,
  clave de formato compartida 7 caracteres) -> JSON completo.
- Archivo `.taj`: ImportTweakActivity `.*\.taj`; primera linea
  `PUtils.pDecrypt`: hex -> XOR clave compartida 12 B (en
  libputils.so offset 0xc549b) -> UTF-8 JNI modificado -> JSON.
- Texto: `taj://` en tabla deofuscada, cargada y descartada en el
  constructor; sin esquema/pegado. No registrar.
- Nube: sin esquema cloud ni IDs.
- Sin LIAPP; Play Integrity no puerta la descarga (200 sin
  cabeceras de integridad; 403 solo al UA python-urllib).
