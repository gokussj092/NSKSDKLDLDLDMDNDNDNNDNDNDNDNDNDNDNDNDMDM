# Resultados (2026-12-18)

- Vivo POST: 200, 616,653 B, SHA-256
  `e45390d9931c6e622f5eeedd708a8a2291e4eb12868df9cb5343327372318790`
  (dos descargas idénticas), Version **6.23** (antes 6.22),
  **40 Servers / 577 Networks**, escaneo genérico recursivo
  **274/277** campos con forma de sobre abiertos; los 3 sellados son
  la plantilla `Networks[0]` (Payload/SNI/V2rayConfig), contados en
  `decryptionStatus`. Nada quitado.
- Asset build 106 `assets/configfile.json`: 566,352 B, SHA-256
  `7175cecf8fa92bf8b89708f1d87c897c4d0f752b3b60e466eae01226c9c1d8c9`,
  Version **3.62**, **24/566**, abre con K2, mismos 3 plantilla.
  Sustituye en el overlay al asset viejo que seguía en el repo.
- Parecidos planos excluidos: `SlowDNSKey` hex-64 (40/40 tras abrir)
  y tokens `V2rayUUID` de 38/76 caracteres.
- Archivo sintético `.atnet` con campo interno sellado: abre
  completo (round-trip exacto).
- Pendiente: archivo `.atnet` real exportado.
