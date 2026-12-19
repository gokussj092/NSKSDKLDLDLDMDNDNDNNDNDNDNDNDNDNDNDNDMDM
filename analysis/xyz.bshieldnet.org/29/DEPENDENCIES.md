# DEPENDENCIES — B SHIELD NET 2.9 (29)

- Decoder: Python ≥ 3.10, `pycryptodome>=3.18.0` (AES), módulo
  compartido `decoders/Python/renz.py` sin cambios (perfil
  `bshield`, XXTEA/Threefish/HKDF).
- Análisis: lector de manifest binario y DEX propio, búsqueda de
  constantes en `libovpn3.so` arm64 y GET HTTPS público al feed.
  No se ejecutó el APK ni código nativo.
