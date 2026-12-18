# Herramientas — MNR TUNNEL PRO 3.2

- Lector DEX propio (strings/clases/métodos, desensamblado
  Dalvik por opcodes) usado para localizar `FileUtils.e`,
  `Ve.n/p/q`, `extractZipConfig` y la URL viva en `onResume`.
- Sonda de campos: escaneo genérico Base64 → XXTEA `4669` →
  desplazamiento −9338, con conteo de abiertos/sellados por
  ubicación (sin imprimir valores).
- El decoder entregado (`MNR_TUNNEL_PRO.py`) es la herramienta
  reproducible final; `--self-test` verifica seed y sintético.
