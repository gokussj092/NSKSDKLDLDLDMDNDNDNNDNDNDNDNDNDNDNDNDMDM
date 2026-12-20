# Herramientas propias (build1442)

- `axml.py` — manifiesto binario (paquete/versión/intents).
- `dex_strings.py` — cadenas DEX (actualizador, esquemas, export).
- `native_string_extract.py` — descifra cadenas ofuscadas de
  `libnative-security.so` parseando cada stub (semilla/xor/rol);
  los valores se imprimen solo en terminal del operador.
- `live_check.py` — POST v2 vivo con secretos de entorno, imprime
  solo conteos.

Decompilación Java con jadx 1.5.3 (clases del actualizador e
integridad) y desensamblado ARM64 con llvm-objdump-23; tabla
RegisterNatives (78 métodos) leída de relocalizaciones ELF.
