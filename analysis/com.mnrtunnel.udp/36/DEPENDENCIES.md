# Dependencias — MNR TUNNEL PRO 3.2

- Decoder: Python ≥ 3.10, biblioteca estándar únicamente
  (XXTEA propio en el módulo; sin pycryptodome ni red salvo el
  `--url` explícito).
- Análisis: lector DEX propio (strings/clases/métodos +
  desensamblado Dalvik) y GET HTTPS público al feed del vendedor.
  No se ejecutó el APK ni código nativo.
