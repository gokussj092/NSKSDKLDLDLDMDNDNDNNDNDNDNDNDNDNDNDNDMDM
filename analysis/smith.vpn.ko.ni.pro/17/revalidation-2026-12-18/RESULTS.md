# Resultados (2026-12-18)

- Vivo GET plano al endpoint original
  (`raw.githubusercontent.com/TkMasterc/LetsVPN/.../README.md`,
  UA Dalvik): **200 dos veces**, 348.761 B, SHA-256
  `c816984b9fbbe4975204ed4171a9478e839a9f9b0b8bd4f1b8aeee85f1c9df25`,
  Version **655**, **43 Servers / 196 Networks**, escaneo genérico
  recursivo **1.490/1.490** campos con forma de sobre abiertos
  (modo 0: 1.175, modo 1: 263, modo 2 invisible: 52; 670 únicos),
  **0 sellados**. Salida idéntica a la del decoder anterior
  (whitelist) sobre el mismo cuerpo. Nada quitado; sin
  `decryptionStatus` porque no hay sellados.
- Parecidos planos excluidos: hex-64, UUID con guiones, puertos,
  palabras, URLs y vacíos quedan intactos y nunca se reportan
  sellados (verificado en test sintético).
- Archivo/texto: `.js`/`.rj` y `letsvpngo://` sintéticos
  verificados (round-trip, campo futuro en 3 modos, sellado
  reportado); engine `.letsvpngo` completo `isPartial: false` y
  sellado `isPartial: true` + `ENCRYPTED_FIELDS_PENDING`; bridge
  supplied de texto OK (venv con Crypto).
- Nube: no existe que conectar.
- Pendiente: muestra `.js`/`.rj` real exportada o enlace
  `letsvpngo://` real. Catálogo del operador: **no necesario** (GET
  público verificado dos veces).
