# Resultados (2026-12-17)

- AT NET en vivo: Version 6.22, 40 Servers, 577 Networks. Todos los
  campos internos abiertos salvo 3 de la red plantilla Networks[0]
  (Payload/SNI/V2rayConfig; idénticos en asset 3.62 y compartidos con
  REG Tunnel; sin clave conocida) contados en `decryptionStatus`.
- Asset incluido AT: Version 3.62, 24 Servers, 566 Networks, abre K2.
- RNV en vivo: Version 4.32, 27 Servers, 503 Networks, 0 campos sin
  abrir. Respuesta byte a byte igual a la captura del lote.
- Archivo sintético `.atnet`/`.rnv` con campo interno sellado: abre
  completo. Asset viejo v1.01: sigue abriendo (K2-old).
- Pendiente: `.atnet`/`.rnv` real exportado; APK nuevo de RNV.
