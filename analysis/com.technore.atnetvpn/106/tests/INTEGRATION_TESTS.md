# Pruebas

- Capturas reales AT/RNV decodificadas con los scripts de staging:
  AT 6.22 40/577 (3 sin abrir contados), RNV 4.32 27/503 (0 sin abrir).
- Asset AT 3.62 y asset viejo 1.01: abren.
- Sintético `.atnet`/`.rnv` con campo interno: abre completo.
- Broker: `supplied-integrations.test.mjs` fija URL y body nuevos de
  at-net-vpn y rnv-tunnel-vpn.
