# Dependencias

Python >=3.10, solo biblioteca estándar. Sin `cryptography`, sin
`Crypto`, sin el módulo compartido `_noobcrypt` (la ruta C0
congelada lo sigue usando como fallback en el engine). Sin red en
los tests; fixtures sintéticos únicamente.
