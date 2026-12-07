# fixtures sinteticos

Vectores generados para los tests: un catalogo y un perfil `.zoba`
ficticios (test.invalid, credenciales sinteticas). Se sellan en
tiempo de test con la contrasena de formato del catalogo
(`securedjson`, OpenSSL Salted__ AES-256-CBC) y con la clave XXTEA
de formato (`.zoba`); ningun byte de catalogo en vivo ni ninguna
credencial real. `synthetic_catalog.json` lleva el certificado
base64 de un PEM sintetico (`-----BEGIN CERTIFICATE-----
SYNTHETIC\n-----END CERTIFICATE-----`).
