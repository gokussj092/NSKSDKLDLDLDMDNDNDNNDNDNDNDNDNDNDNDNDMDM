# Resultados

| Ruta | Estado | Evidencia |
|---|---|---|
| Catálogo incluido | completo | `res/aa/d.js` Version 3.0.22, 14 servidores / 280 redes, 1750/1750 campos, 0 sellados (modo0 1300, modo1 422, modo2 28); salida idéntica al lector previo |
| Catálogo vivo | autenticado, no reverificado | sonda anónima 2026-12-18 HTTP 404 (esperado); secreto de operador ausente en esta VM; última prueba autenticada 2026-11-01: 8.0.61, 47/273, 0 sellados |
| Archivo `.vipsnipherpro` | histórico RENZ, sintético verificado | catálogo incluido como archivo abre (3.0.22, 14/280); falta muestra real exportada |
| Texto `vipsnipherpro://` | histórico RENZ, sintético verificado | mismo sintético; build 29 no declara esquema propio en manifest/DEX |
| Nube | no existe que conectar | sin esquema deep-link propio |
| Icono | original idéntico | `res/i/cb.png` 512×512, 25374 B |

Tests locales: suite enfocada 7/11 OK en esta VM; 3 errores por
falta de `java` (oráculo `seal()`) y 1 preexistente de entorno
(worker aislado sin PyCryptodome en el subproceso, también falla en
el árbol CAT 144 sin overlay). Lógica sellada verificada directa:
29 sobres, 28 abiertos, 1 sellado reportado.
