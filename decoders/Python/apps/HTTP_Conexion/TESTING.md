# Validación de HTTP Conexión

```sh
$PY -m unittest discover -s tests -p 'test_http_conexion*.py' -v
node --test cloud/web/tests/http-conexion.test.mjs \
  cloud/web/tests/http-conexion-firebase.test.mjs \
  cloud/web/tests/http-conexion-hxc3.test.mjs \
  cloud/web/tests/compose-env-contract.test.mjs
```

CAT 169 misma tanda (1.4.6/146, sin desplegar): HXC3 sintético
completo en Node y Python (firma Ed25519, PBKDF2/HKDF/AES-GCM/gzip,
bundle v2, `HXC3B64:`, fail-closed sin env, tamper rechazado, campo
GCM malo nunca cae a texto cifrado), legado glyph/GCM de 1.2.9 sin
regresión, y verificación real contra el live v157 (308 servidores,
14.178 hojas, 3.223 campos GCM + 2 `ServerIP` en claro, 0 sellados)
con el secreto solo en env local privado, nunca en fixtures/git.

Pendiente para desplegar: instalar
`SPDECODE_HTTP_CONEXION_HXC3_SECRET` en el env protegido del VPS
(ZIP privado) antes del deploy server+bot; sin eso la tarjeta queda
deshabilitada a propósito.
