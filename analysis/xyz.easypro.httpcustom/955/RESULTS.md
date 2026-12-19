# HTTP Custom 8.1.22 (build 955) — resultados 2026-12-19

Muestras reales .hc (6, mismo perfil V2Ray), credenciales aportadas por el
operador y no almacenadas en el repo.

| Muestra | Sobre | Schema/schedule | Resultado |
|---|---|---|---|
| open | HCX4 OK | HCCFG 14/n19, h=0 | PASS, accessMode none, 1 perfil, 75 campos hoja, 0 sellados |
| closet (lock_all) | HCX4 OK | HCCFG 14/n19, h=0 | PASS, accessMode lock_all, 75 campos, 0 sellados |
| closet + bloquear root | HCX4 OK | HCCFG 14/n19, h=0 | PASS, lock_all + blockRoot=true, 75 campos, 0 sellados |
| closet + password | HCX4 OK | HCCFG 14/n19, h=1 | PASS con la contrasena aportada, lock_all, 75 campos, 0 sellados |
| closet + HWID | HCX4 OK | HCCFG 12/n16, h=0 | UNSUPPORTED_SCHEMA (n16 cerrado offline) |
| closet + HWID + password | HCX4 OK | HCCFG 12/n16, h=1 | UNSUPPORTED_SCHEMA (n16 cerrado offline) |

Conclusion: 8.1.22 no cambia el formato sin HWID (sigue HCCFG 14/n19 de
8.1.5/942 y el decoder actual lo abre completo); con HWID exporta HCCFG
12/n16, que sigue cerrado sin captura en vivo. Solo se actualiza la
etiqueta de version 955 y este expediente. Sin catalogo vivo (file-only),
texto/nube hccloud sin cambios.
