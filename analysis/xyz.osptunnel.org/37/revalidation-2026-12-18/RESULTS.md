# Resultados (2026-12-18)

- Vivo GET original (UA Dalvik): 200 dos veces, 749.464 B, SHA-256
  `d01f26911727d48ad509fb531b7d74a5780a80ce29ba90481b64b355d44e6aed`,
  Version **41.51**, **74 Servers / 615 Networks** (480 con
  Payload, 461 con SNIHost; 26 V2Ray, 3 SlowDNS, 34 CustomCert),
  escaneo genérico recursivo **4.704/4.704** campos con forma de
  sobre abiertos (1.640 únicos), **0 sellados**. Resultado
  idéntico al decoder anterior sobre el mismo cuerpo. Nada quitado.
- Parecidos planos excluidos con evidencia del vivo: `PubKey`
  hex-64 (3/3 tras abrir), UUID con guiones, tokens cortos.
- Archivo/texto: `.osp` + `osptunnel://` + alias `osp://` +
  cifrado directo + JSON en claro, sintético verificado
  (round-trip, campo futuro y sellado reportado).
- Pendiente: archivo `.osp` real exportado y enlace
  `osptunnel://` real.
