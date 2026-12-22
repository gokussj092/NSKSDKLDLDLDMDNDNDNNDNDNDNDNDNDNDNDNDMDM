# TECHPLUG VPN 1.0.3 (code 4) — análisis

- Paquete: `za.co.techplug.vpn` (código interno `za.co.topprivateplug`)
- APK analizado: build **debug** suministrado, 62,404,513 bytes,
  SHA-256 `010c71e2cfbf8e0d2b4a89e2c5869f59533ad77c99584b5e05874dce0a8336b6`
- minSdk 21, targetSdk 35, compileSdk 35. Una activity (launcher), un
  `VpnService` y un provider de actualizaciones, estos dos últimos no
  exportados.

## Cómo funciona

No hay exportación de archivos ni catálogo público. El acceso es un
código de activación ligado a una llave EC P-256 guardada en Android
Keystore: el servicio de cuentas emite un desafío
(`POST /v1/challenge`), la app lo firma (`SHA256withECDSA`) y activa
(`POST /v1/activate`), recibiendo un token Bearer. Con ese token pide
los perfiles asignados (`GET /v1/profiles`) y, por perfil, la
configuración Xray completa (`POST /v1/connect`: VLESS/Trojan sobre
WebSocket + TLS, con un lease corto que se renueva con heartbeat y se
libera en `/v1/xray/disconnect`). El motor es AndroidLibXrayLite /
Xray-core (librería nativa `libgojni.so`, assets geoip/geosite).

En vivo (2026-12-22, código del operador): 1 perfil asignado, 1
conexión, configuración completa, 105 campos en el documento
decodificado, 0 sellados. El decoder del repositorio
(`decoders/Python/apps/TechPlug_VPN/techplug_vpn.py`) valida el bundle
`spdecode-techplug-v1` que arma el broker y elimina cualquier clave
lease/token/code antes de entregar el resultado.

## Forense de seguridad (publicable)

### Permisos

Solo 5 permisos, ninguno peligroso (sin ubicación, contactos, cámara,
micrófono, SMS, almacenamiento ni identificador publicitario):

| Permiso | Uso | ¿Necesario? |
|---|---|---|
| `INTERNET` | cuenta + túnel | Sí |
| `ACCESS_NETWORK_STATE` | estado/validación de red | Sí |
| `FOREGROUND_SERVICE` | servicio VPN en primer plano | Sí |
| `FOREGROUND_SERVICE_SYSTEM_EXEMPTED` | tipo de FGS del túnel | Amplio; es el tipo que declara el servicio |
| `REQUEST_INSTALL_PACKAGES` | auto-actualización fuera de tienda | Solo para su propio actualizador; es el permiso más delicado de la lista |

`usesCleartextTraffic=false`, `allowBackup=false`. El build analizado
es `debuggable=true` (build debug/piloto): si ese mismo APK se
distribuyera tal cual, otra persona con acceso físico/USB podría
inspeccionar los datos de la app. No se pudo verificar un build de
producción firmado distinto.

### IP real, ubicación y datos del dispositivo

- El servidor de cuentas ve necesariamente la **IP real** en las
  llamadas directas (activación, perfiles y primera conexión van sin
  túnel; después el control puede ir por el propio túnel). Como en
  todo VPN, el operador del servidor de salida puede ver destinos y
  metadatos del tráfico que sale por él; el registro que guarde en el
  servidor no es auditable desde la app.
- **Sin GPS ni permiso de ubicación.** La operadora se infiere en el
  teléfono del MCC/MNC de la red (`getNetworkOperator`: MTN / Telkom /
  Cell C, Sudáfrica) para elegir perfil; esa selección viaja al
  servidor como parte de la cuenta/perfil.
- En el código de la app **no** se envían IMEI, ANDROID_ID, MAC,
  marca, modelo ni versión de Android. Sí se registra una **llave
  pública EC persistente por dispositivo** (identificador estable del
  aparato ante el servicio, usado para limitar dispositivos), y la
  cuenta lleva conteo de dispositivos, presencia/`last_seen` y totales
  de subida/bajada: el heartbeat reporta bytes up/down de la sesión
  para renovar el lease (~30 s), y hay endpoints de resumen e
  historial de uso.
- La ubicación del servidor de salida en el perfil en vivo venía sin
  verificar (campos de ubicación vacíos, `verified=false`): la app no
  aporta evidencia de dónde sale realmente el tráfico.

### Rastreadores

No se encontró ningún SDK de publicidad, analítica o crash reporting
(sin Firebase/Analytics/Crashlytics, AdMob, AppsFlyer, Adjust, Sentry,
Mixpanel, etc. en el código ni en los strings del dex). La única
librería grande es Xray-core nativo, no auditada línea por línea aquí.

### Destinos de datos

- `techplug-vpn-production.up.railway.app` (HTTPS): cuenta, perfiles,
  conexión, heartbeat, uso y manifiesto de actualización
  (`/updates/latest.json` y APK de actualización del mismo host).
- Servidor VPN asignado al perfil (host/SNI no se publican aquí),
  puerto 443, VLESS sobre WebSocket + TLS.
- DNS del túnel: 1.1.1.1 y 8.8.8.8 (declarados en el `VpnService`).
- `www.gstatic.com/generate_204` y `cp.cloudflare.com/generate_204`:
  sondas de conectividad a través del túnel (esos servicios ven la IP
  de salida del VPN, no la real, si el túnel está activo).
- Solo si el usuario los abre: `fast.com` (prueba de velocidad) y
  `wa.me` (compra/soporte por WhatsApp; el mensaje prellenado puede
  incluir la referencia de cuenta y la operadora, ligando el número de
  WhatsApp con la cuenta).

### Cifrado y protecciones

- Cuenta por HTTPS con verificador del sistema, sin seguir
  redirecciones; la app rechaza orígenes que no sean HTTPS.
- Túnel en vivo: VLESS + WebSocket + TLS, `allowInsecure=false`, TLS
  mínimo 1.2. **Pero** el perfil trae una bandera `insecure_tls` que el
  servidor puede activar para desactivar la verificación del
  certificado (la app muestra aviso en ese caso): la seguridad del
  túnel depende de lo que decida el servidor.
- Datos guardados (token, catálogo, perfiles, historial) cifrados con
  AES-GCM y llave en Android Keystore; en Android antiguo, envoltura
  RSA. La llave de dispositivo nunca sale del Keystore.
- Actualizaciones verificadas: mismo host HTTPS fijo, SHA-256 del APK,
  mismo paquete, versión mayor y misma firma que la instalada antes de
  abrir el instalador. Aun así, instalar APK fuera de tienda con
  `REQUEST_INSTALL_PACKAGES` es una superficie de riesgo permanente.
- Sin always-on ni kill switch (la propia app lo dice: piloto;
  `SUPPORTS_ALWAYS_ON=false`): si el túnel cae, el tráfico puede salir
  por la conexión normal hasta reconectar.
- Compartir por proxy local (opcional, manual): proxy HTTP con
  autenticación Basic y contraseña aleatoria, solo en la red local y
  solo CONNECT al 443; las credenciales del proxy viajan sin TLS dentro
  de la LAN (la app lo advierte). El contenido HTTPS sigue cifrado.
- Rutas IPv4 e IPv6 completas por el túnel y bloqueo IPv6 en las
  reglas de control; la propia app se excluye del túnel para el
  control de cuenta.

### Veredicto: DUDOSA

Evidencia a favor: permisos mínimos sin ninguno peligroso, sin
rastreadores ni publicidad, HTTPS estricto, túnel TLS verificado en el
perfil en vivo, bóveda AES-GCM con Keystore, actualizaciones con
checksum y firma verificados.

Evidencia en contra: build analizado depurable, permiso de instalar
paquetes con auto-actualización fuera de tienda, sin kill switch ni
always-on, el servidor puede desactivar la verificación TLS del túnel
vía `insecure_tls`, identificador de dispositivo persistente con
telemetría de presencia y consumo, compra/soporte por WhatsApp que
liga teléfono y cuenta, ubicación de salida sin verificar y registro
del servidor no auditable. No se encontró exfiltración oculta ni
rastreadores, por eso no es "insegura"; las dudas anteriores impiden
llamarla "segura".

Nadie nos paga por este análisis y no recomendamos otra app en su
lugar: con esta evidencia, el usuario elige.
