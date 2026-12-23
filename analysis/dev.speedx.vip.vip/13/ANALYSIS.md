# Análisis forense de seguridad — ATR TUNNEL 1.3

**App analizada:** ATR TUNNEL 1.3 (versionCode 13)
**Paquete:** `dev.speedx.vip.vip` (código interno `renz.javacodez.vpn`)
**Fecha del análisis:** 22 de diciembre de 2026
**Método:** análisis estático del APK base + splits (arm64-v8a, es, xhdpi), código descompilado con jadx y strings ofuscados decodificados. No se hizo captura de tráfico en un teléfono real, por lo que lo que un SDK envíe por dentro en tiempo de ejecución no se puede descartar al 100%.
**SHA-256 del APK base:** `64be4636f8769ef01f0a9c385245e48621765097f99bad35ad70bbc2096730e3`

> **Aviso importante:** nadie me paga por este análisis, no se recomienda ninguna otra app y la decisión final de usarla o no es de cada usuario. Esto es información para que elijas con datos, no una orden.

---

## Veredicto: INSEGURA

No es por rastreo masivo — en eso es de las más limpias que he revisado — sino por dos fallos graves de seguridad que afectan directamente a tus credenciales y a las configuraciones que importas:

1. **Lleva una credencial de GitHub incrustada en el APK** con la que sube y baja configuraciones "cloud" a un repositorio. Cualquiera que extraiga esa credencial (está dentro de la app que todos descargan) puede usarla fuera de la app, con el alcance que tenga ese token, sobre el repositorio donde viven las configuraciones que otros usuarios importan.
2. **En SSH acepta cualquier clave de servidor sin verificarla** (`verifyServerHostKey` devuelve siempre `true`). Un intermediario en tu red puede hacerse pasar por el servidor SSH y quedarse con tu usuario y contraseña.

A eso se suman el tráfico en claro permitido a nivel de app, copia de seguridad activada, varias pantallas exportadas a otras apps y una política de privacidad que no menciona varios de los destinos reales.

---

## 1. Permisos

**Lo bueno:** no pide permisos peligrosos. No hay ubicación, teléfono, contactos, SMS, cámara, micrófono, almacenamiento ni lista de apps instaladas. La lista completa declarada es:

- `INTERNET`, `ACCESS_NETWORK_STATE`, `CHANGE_NETWORK_STATE`, `WAKE_LOCK`
- `FOREGROUND_SERVICE` y `FOREGROUND_SERVICE_SPECIAL_USE` (para mantener el túnel vivo)
- `POST_NOTIFICATIONS`
- `USE_CREDENTIALS` (legado, sin uso visible)
- Publicidad: `com.google.android.gms.permission.AD_ID` y los tres permisos de Ad Services de Android (`ACCESS_ADSERVICES_AD_ID`, `ACCESS_ADSERVICES_ATTRIBUTION`, `ACCESS_ADSERVICES_TOPICS`)
- `com.google.android.c2dm.permission.RECEIVE` (notificaciones push de Firebase)
- `com.android.vending.CHECK_LICENSE` (verificación de licencia de Play, vía PairIP)

**Lo delicado, sin ser un permiso clásico:** la función **IP Hunter** pide convertirse en tu **asistente por defecto** del teléfono (servicio de interacción de voz, `BIND_VOICE_INTERACTION`). Es un rol privilegiado del sistema: solo actívalo si entiendes lo que implica, y revócalo cuando no lo uses. Su función real es leer tu IP local de datos móviles y reiniciar la sesión de datos hasta que la IP coincida con el patrón buscado; no envía esa IP a ningún servidor según el código revisado.

## 2. ¿Manda tu IP real, ubicación, marca/modelo o IDs?

- **IP real / ubicación:** en el código propio **no hay** llamadas a servicios tipo ip-api/ipinfo ni lectura de ubicación GPS. La IP que muestra IP Hunter es la local de la interfaz de red, leída en el propio teléfono.
- **Marca / modelo / Android:** solo aparecen en la pantalla local de error cuando la app crashea (marca, dispositivo, modelo, SDK y versión de Android), para que tú se la enseñes al desarrollador si quieres. En el código revisado **no se envía** automáticamente a ningún servidor; no hay Crashlytics ni envío de logs a Telegram u otro destino.
- **IDs persistentes:** el código propio no lee IMEI, Android ID real ni MAC. Curiosamente, la clave XUDP de V2Ray usa el texto fijo `"android_id"` rellenado, no tu identificador real — eso es bueno para tu privacidad. Los IDs que sí existen vienen de los SDK de Google (ver siguiente punto): ID de publicidad (AD_ID), App Set ID e ID de instalación de Firebase.
- **Antes del túnel, tu IP real sí queda expuesta** a los destinos del punto 4 (catálogo, anuncios, Firebase), porque todo eso se contacta al abrir la app, sin túnel. Eso es normal en estas apps, pero debes saberlo: el servidor del catálogo y Google ven tu IP real y tu país aproximado cada vez que abres la app.

## 3. Rastreadores y SDK de terceros

| SDK | Para qué | Cuándo actúa |
|---|---|---|
| Google AdMob 25.4.0 (banner, interstitial, rewarded, app-open) + UMP 4.0.0 (consentimiento) | Publicidad; la app se financia viendo anuncios a cambio de tiempo de conexión | Al abrir (splash), tras el consentimiento UMP; `DELAY_APP_MEASUREMENT_INIT=true` retrasa la medición |
| Firebase Cloud Messaging + Firebase Installations + DataTransport (CCT) | Notificaciones push e ID de instalación | Desde el arranque (provider de inicialización automática) |
| Google Play Services Measurement / Ads Identifier / AppSet | Medición publicitaria e identificadores | Con los anuncios |
| PairIP (licencia de Play) | Comprobar que la app viene de Google Play | Al arrancar; si detecta instaladores tipo `.np`/`.mt` (parcheadores), se cierra |
| WorkManager, Room, MMKV, Volley, OkHttp (ofuscado) | Infraestructura interna | — |

**No se encontró** Unity Ads, OneSignal, Facebook, Adjust, AppsFlyer, Sentry ni Crashlytics. El rastreo se limita al ecosistema Google (anuncios + Firebase), que aun así puede asociar tu IP, ID de publicidad, modelo de teléfono y actividad en la app con fines publicitarios — la propia política de privacidad de la app lo reconoce para AdMob.

## 4. Destinos de datos (qué manda y a dónde, antes del túnel)

1. **Catálogo de servidores:** al entrar a la pantalla principal, si la firma es la original, descarga la lista de servidores desde `https://habibipro.xyz/api/app` (con un identificador de app en la URL) usando Volley. Es HTTPS, sin datos personales en la petición más allá de lo que cualquier conexión revela (tu IP y el User-Agent por defecto). La respuesta viene cifrada y se descifra en nativo.
2. **Google (AdMob/UMP/Firebase):** peticiones de anuncios y registro push desde el arranque, con los identificadores del punto 3.
3. **GitHub (solo si usas Cloud Import/Export):** las configuraciones `zam://` se suben y descargan de `api.github.com`, repositorio `RenzoSenpai/Zan-VIP-NET-Cloud`, carpeta `config/`, autenticándose con el token incrustado (ver punto 6). La configuración viaja cifrada con la clave nativa de la app, pero esa clave es la misma para todas las instalaciones: cualquiera con la app puede descifrar una configuración ajena si consigue el enlace o accede al repositorio.
4. **Enlaces externos:** Telegram (`t.me/atrtunnel`) y canal de WhatsApp, solo si los tocas.
5. **Servidor VPN elegido:** al conectar, tus credenciales SSH/OpenVPN/V2Ray van a ese servidor, como en cualquier app de este tipo. El operador de ese servidor puede ver tu IP real y tu tráfico saliente.

No se encontró ningún destino oculto adicional en el código propio ni en los strings decodificados.

## 5. Cifrado y protección del túnel

- **Protocolos:** SSH, OpenVPN (OpenVPN3 nativo), V2Ray/Xray (VMess, VLESS, Trojan, Shadowsocks, SOCKS, WireGuard, Hysteria2), DNSTT/SlowDNS, payloads HTTP/SSL. El cifrado del túnel depende del protocolo y del servidor; en VLESS la app genera enlaces con `encryption=none` apoyándose en TLS/WebSocket/gRPC, lo habitual.
- **Fallo grave — SSH sin verificación de servidor:** `SSHVPNService.verifyServerHostKey(...)` registra la huella en el log y devuelve siempre `true`. No hay fijación de clave ni aviso si la clave cambia. En una red hostil (Wi-Fi público, operador, intermediario), pueden suplantar el servidor y capturar tu usuario/contraseña SSH.
- **TLS de V2Ray:** existe el campo `allowInsecure` en la configuración (heredado de v2rayNG); si una configuración importada lo trae activado, se aceptan certificados no válidos. Revisa las configuraciones que importes.
- **Tráfico en claro permitido:** el manifiesto declara `usesCleartextTraffic=true`, así que la app puede hacer peticiones HTTP sin cifrar (los payloads/proxies de este tipo de apps lo usan). Los destinos propios revisados usan HTTPS, pero la puerta queda abierta.
- **Configuraciones `atrtunnel://`:** se cifran/descifran en código nativo (`RenzUtils.encrypt/decrypt` dentro de `libovpn3.so`) con clave compartida por todas las copias de la app. Es ofuscación, no secreto: no compartas una configuración pensando que nadie puede leerla.
- **DNS:** usa el DNS de la red/configuración, con respaldo a DNS de Google (`8.8.8.8` / `8.8.4.4`) si se activa esa opción; hay DNS personalizado y DNSTT. No se verificó en vivo si hay fugas DNS al caer el túnel.
- **Kill switch:** no se encontró un interruptor de bloqueo propio. Solo el servicio V2Ray declara soporte de "always-on" de Android; si el túnel cae, el tráfico puede salir por tu conexión normal sin aviso. Activa "VPN siempre activa + bloquear conexiones sin VPN" en los ajustes de Android si tu versión lo permite.
- **Copia de seguridad:** `allowBackup=true`, tus configuraciones guardadas pueden salir en copias de seguridad del sistema.
- **Componentes exportados:** varias pantallas (principal, IP Hunter, anuncios, Wi-Fi tethering, logs, selector de archivos, desconexión, error, privacidad) están `exported=true`, así que otras apps pueden abrirlas. No se vio que eso exponga credenciales directamente, pero es superficie de ataque innecesaria.
- **No es debuggable** y comprueba su propia firma e instalador antes de funcionar; eso protege contra copias parcheadas, no a ti frente al desarrollador.

## 6. El problema del token de GitHub incrustado

La función Cloud Export sube tu configuración cifrada a un repositorio de GitHub y te devuelve un enlace `zam://`; Cloud Import la descarga. Para hacerlo sin pedirte cuenta, la app lleva **una credencial de GitHub escrita dentro del APK** (ofuscada con el mismo sistema de strings que el resto, ya decodificable) y la manda como `Authorization: token …` a `api.github.com`.

Consecuencias prácticas:

- Quien extraiga el token puede usarlo **fuera de la app**, con los permisos que tenga concedidos sobre ese repositorio (como mínimo, leer y escribir configuraciones, porque la app hace ambas cosas).
- Podría alterar o borrar configuraciones que otros usuarios importen después, o descargar las que haya subidas.
- Como el cifrado de las configuraciones usa una clave común a todas las instalaciones, una configuración descargada de ese repositorio es legible por cualquiera que tenga la app.

No publico el token ni lo he usado: el hallazgo es que existe y viaja en cada copia de la app. La solución correcta sería un servidor propio con autenticación por usuario o enlaces firmados de un solo uso, nunca una credencial maestra en el cliente. Mientras tanto, **no subas a la nube de esta app configuraciones con credenciales que te importe perder**, y trata cualquier enlace `zam://` como si fuera la configuración en claro.

## 7. Política de privacidad

La app incluye una política local que dice no recopilar datos personales y reconoce que AdMob puede recoger ID de dispositivo/publicidad, IP y ubicación. **No menciona** Firebase Cloud Messaging/Installations, el servidor del catálogo (`habibipro.xyz`), la subida de configuraciones a GitHub ni PairIP. Está incompleta frente a lo que la app realmente hace.

## 8. Resumen para el usuario

**A favor:**
- Sin permisos peligrosos (nada de ubicación, teléfono, contactos, SMS o almacenamiento).
- Sin servicios de IP/ubicación, sin Crashlytics, sin envío de logs a terceros, sin rastreadores fuera de Google.
- Catálogo por HTTPS; consentimiento UMP antes de anuncios; no debuggable; verifica su firma.

**En contra:**
- Credencial de GitHub incrustada con escritura sobre el repositorio de configuraciones cloud.
- SSH acepta cualquier servidor sin verificar su clave (riesgo de robo de credenciales).
- Anuncios y Firebase contactan a Google con tu IP real antes de conectar el túnel.
- `usesCleartextTraffic` y `allowBackup` activados; pantallas exportadas; sin kill switch propio confirmado.
- IP Hunter pide ser tu asistente por defecto.
- Política de privacidad incompleta.

**Veredicto final: INSEGURA**, por el token incrustado y la falta de verificación SSH. Si aun así decides usarla: no uses Cloud Export con credenciales importantes, evita SSH en redes que no controlas, no actives IP Hunter como asistente salvo que lo necesites, y activa el bloqueo de conexiones sin VPN en Android. La elección es tuya.

---

*Análisis realizado por Ghost Developer (@GhostDeve). Nadie paga por este análisis, no se recomienda ninguna otra app y cada usuario elige libremente si la usa o no. Hallazgos basados en la versión 1.3 analizada; futuras versiones pueden corregirlos o cambiar el panorama.*
