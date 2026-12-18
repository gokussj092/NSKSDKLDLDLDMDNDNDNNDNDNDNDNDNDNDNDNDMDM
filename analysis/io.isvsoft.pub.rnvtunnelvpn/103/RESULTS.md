# Resultados — RNV Tunnel VPN 103

- Vivo: Version 4.33, 27 Servers, 503 Networks, 220/220 campos
  internos abiertos, 0 sellados. Completo.
- Asset build 103: Version 3.62, 24/566; 3 campos plantilla de
  `Networks[0]` sellados y reportados en `decryptionStatus`.
  Parcial honesto solo del asset embebido.
- Archivo `.rnv`: sintético verificado (round-trip exacto, campos
  internos abiertos); falta muestra real exportada.
- Texto: sin esquema propio. Nube: tarjeta existente sin cambio.
- Decoder refrescado: escaneo genérico recursivo con
  `decode_fields` (conteos sin valores), resultado JSON solo datos
  (`decryptionStatus` solo si algo queda sellado).
