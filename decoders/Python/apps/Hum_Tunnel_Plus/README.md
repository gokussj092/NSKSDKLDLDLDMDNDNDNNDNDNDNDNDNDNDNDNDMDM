# Hum Tunnel Plus 2.0 (com.humtunnel.plus, code 11)

- Catalogo vivo completo verificado 2026-12-19: Version 1.69,
  19 servidores / 57 redes HTTP + 21 SSL, 229 campos anidados
  AAK2/AAK3 abiertos, resultado 1.604 campos hoja, 0 sellados.
- Descarga: GET raw.githubusercontent (repo privado) con
  `User-Agent: HumTunnelPlus`, `Accept: application/json, text/plain, */*`
  y `Authorization: token <token de la app>`. Sin token: HTTP 404.
  El token va solo por env `SPDECODE_HUMTUNNELPLUS_GITHUB_TOKEN`
  (ZIP privado para Pedro); nunca en git/chat.
- Formato: `AAK3:` AES-256-GCM+gzip, `AAK2:` AES-256-CBC, legado
  XXTEA base64, JSON en claro. Escaneo generico recursivo de campos
  internos; resultado sin APIs de descarga ni aviso.
- Archivo: exporta `<FileName>.json` (AAK3:) e importa `*/*`;
  sin sufijo registrable. Texto: pegar AAK3:/AAK2: desde
  portapapeles. Nube: no existe. Sin Play Integrity en la ruta:
  Pedro no envia catalogo por canal.
- Seed incluido: Version 1.0, 2/1/0, 0 sellados.
- Falta muestra real exportada `.json` y texto AAK3: real.
