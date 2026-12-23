# Análisis forense de seguridad — CrissenHz Servers 8.8

**App analizada:** CrissenHz Servers 8.8 (versionCode 88)
**Paquete:** `com.crissenhz.servers`
**Fecha del análisis:** 22 de diciembre de 2026
**Método:** análisis estático del APK base + splits, código descompilado
con jadx y strings ofuscados decodificados. No se hizo captura de
tráfico en un teléfono real, por lo que lo que un SDK envíe por dentro
en tiempo de ejecución no se puede descartar al 100%.
**SHA-256 del APK base:** `cdc524daa0606acae40b281b912aa64cce3832595e2cc1e7bf5a2e44ea3a00b0`

> **Aviso importante:** nadie me paga por este análisis, no se
> recomienda ninguna otra app y la decisión final de usarla o no es de
> cada usuario. Esto es información para que elijas con datos, no una
> orden.

---

## Veredicto: DUDOSA

No se encontró envío de tu IP real a servicios tipo ip-api, ni logs a
Telegram, ni rastreadores fuera del ecosistema Google. Lo dudoso es la
combinación de permisos innecesarios para un cliente VPN (cámara y
almacenamiento), tráfico en claro permitido a nivel de app, copia de
seguridad activada y publicidad con identificador publicitario desde
el arranque. Además, el cifrado de los campos del catálogo es solo
ofuscación con claves fijas dentro del APK: cualquiera puede abrir
esos valores, así que no protegen nada frente a terceros.

## 1. Permisos

Declarados en el manifiesto: `INTERNET`, `ACCESS_NETWORK_STATE`,
`ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `FOREGROUND_SERVICE`
(+ `CONNECTED_DEVICE` y `SPECIAL_USE`), `POST_NOTIFICATIONS`,
`WAKE_LOCK`, `VIBRATE`, `POWER_SERVICE`, `CAMERA`,
`READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE` y los tres permisos
de Ad Services de Android (`AD_ID`, `ATTRIBUTION`, `TOPICS`).

- **Innecesarios para conectar un túnel:** `CAMERA` y el almacenamiento
  externo de lectura/escritura. Un cliente VPN no necesita la cámara;
  si la app la pide en tiempo de ejecución, denegarla no debería
  afectar la conexión.
- **No pide:** ubicación, teléfono, contactos, SMS, micrófono ni lista
  de apps instaladas.

## 2. ¿Manda tu IP real, ubicación, marca/modelo o IDs?

- **IP real / ubicación:** en el código revisado no hay llamadas a
  servicios tipo ip-api/ipinfo ni lectura de ubicación GPS. Antes del
  túnel, tu IP real sí queda expuesta a los destinos del punto 4
  (catálogo, anuncios, Firebase), como en cualquier app que contacta
  servidores al abrir.
- **Marca / modelo / Android:** sin evidencia de envío automático en
  el código propio revisado; los SDK de Google sí reciben datos del
  dispositivo para publicidad/medición.
- **IDs:** existe el ID de publicidad (AD_ID/Ad Services) y el ID de
  instalación de Firebase. No se encontró lectura de IMEI ni de MAC en
  el código propio.

## 3. Rastreadores y SDK de terceros

| SDK | Para qué | Cuándo actúa |
|---|---|---|
| Google AdMob + Ad Services | Publicidad con identificador publicitario | Desde el arranque / con los anuncios |
| Firebase (Messaging, Remote Config) | Push y configuración remota (de ahí salen las URLs del catálogo) | Desde el arranque |

No se encontró Unity Ads, OneSignal, AppsFlyer, Adjust, Sentry ni
Crashlytics en los strings del APK. (El paquete `facebook/rebound` es
una librería de animaciones, no el SDK social de Facebook.)

## 4. Destinos de datos

1. **Catálogo de servidores:** Firebase Remote Config resuelve las
   fuentes emparejadas (servers/users) alojadas en GitHub raw; la
   descarga es HTTPS y la respuesta viene cifrada en capas (ver punto
   5). El servidor ve tu IP real al descargar, antes del túnel.
2. **Google (AdMob/Firebase):** peticiones de anuncios y registro
   push desde el arranque, con los identificadores del punto 3.

## 5. Cifrado

- **Catálogo externo:** contenedor con clave estática derivada en la
  app (misma familia TeamHz); ofuscación, no secreto.
- **Campos internos (ServerIP, SNI, Payload, credenciales, DNS,
  SlowDNS, UDP, proxy, V2Ray):** capa Java `GenCompat` con claves
  estáticas fijas dentro del APK (AES-128-CBC con IV cero + Caesar +
  stream xorshift determinista, sin atadura al teléfono ni Play
  Integrity). En CAT 168 se desofuscó y los 98/98 valores del
  catálogo vivo abren fuera de la app: ese cifrado no protege los
  datos frente a nadie que descargue el APK.
- **Texto `hexsecure://`:** ChaCha20-Poly1305, capa distinta de la de
  los campos del catálogo.
- **A nivel de app:** `usesCleartextTraffic=true` (tráfico HTTP en
  claro permitido) y `allowBackup=true` (los datos de la app entran
  en copias de seguridad). Hay 9 componentes exportados a otras apps.

## Conclusión

**DUDOSA.** Úsala solo si aceptas publicidad con ID publicitario,
permisos de cámara/almacenamiento que un VPN no necesita y tráfico en
claro permitido. Deniega la cámara si te la pide. Y no trates los
servidores/credenciales del catálogo como secretos: están protegidos
solo por ofuscación con claves públicas dentro del APK.

— Ghost Developer (@GhostDeve)
