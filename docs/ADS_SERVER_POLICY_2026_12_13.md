# Anuncios ligados al servidor + cuenta/créditos servidor (2026-12-13)

Estado: implementado en rama, **sin merge y sin desplegar**. Reconciliado
2026-12-13 a la decisión de Pedro (arranque suave): la política nace en
**modo sombra** — mide directiva/reportes/deuda sin bloquear a nadie — y
solo bloquea si Pedro la pasa a `enforce` tras medir 7-14 días. Una sola
implementación: `feat/ads-server-linked-policy`.

## Qué hace (opción 3)

- En cada decode gratuito exitoso (archivo/texto/import cloud, ops 5-9) el
  servidor decide y responde `ads:{required,token,expiresAt,reason}`.
  La política vive en los handlers (`c3-gateway`, `c35-gateway`), no solo
  en el transporte, para que ninguna entrada de decode se la salte.
- Token opaco de un solo uso para contar, ligado al hash del dispositivo
  `sha256(claims.key)` y a la cuenta verificada si la hay. En Postgres
  (migración `018_ads_policy.sql`) solo se guarda su digest SHA-256.
  Estados: `issued/displayed/closed/skipped/expired`, con TTL.
- Op nueva **31 `ads/report`** (clase metadata: no gasta cuota de decode)
  para reportar `displayed/closed/skipped/failed`. Idempotente: repetir
  el mismo evento es un no-op, así el outbox persistente de la app puede
  reintentar sin duplicar. Un reporte tardío des-cuenta el miss.
- Solo cuentan como *missed* los tokens requeridos que expiran **sin
  ningún reporte**. `skipped/failed` con motivo benigno (`load_failed`,
  `display_failed`, `not_ready`, `no_fill`, `consent`, `premium_local`)
  nunca castiga: el fill bajo no es culpa del usuario.
- Tras `SPDECODE_ADS_MISSED_LIMIT` misses seguidos (default **10**, la
  deuda suave elegida por Pedro), en modo `enforce` los decodes gratuitos
  siguientes esperan la pausa de `SPDECODE_ADS_COOLDOWN_SECONDS` (default
  **3600 s = 1 hora**) y reciben `AD_REQUIRED` (429) con
  `retryAfterSeconds`, interpretable por la app. En modo sombra (default)
  esa misma deuda solo se mide (`wouldBlock`), nunca bloquea ni arma
  cooldown. Servida la pausa, los misses se perdonan. Un `displayed`
  también resetea el contador. `no_fill` cuenta como cumplido.
- Premium (ads-free) verificado en servidor queda exento; se decide desde
  `entitlements`, nunca desde un flag del cliente. Email sin verificar no
  es premium.
- Fallos de decode y `PASSWORD_REQUIRED`/HWID no cuentan ni reciben
  directiva (mismo predicado que la racha: `status=success` + `rawText`).
- **Catálogos excluidos en v1** (Nur op 9 y server-vpn op 12): sus
  respuestas salen de una caché compartida y no deben llevar un token por
  dispositivo ni contar como decode. La app sí manda ahora el
  `accountToken` también en Nur/server y el servidor lo retira antes de
  validar. Activar catálogos es una decisión posterior de Pedro.
- Fail-open: si Postgres/auth falla, el decode se entrega sin directiva y
  la app usa el pacing local legacy. La contabilidad de anuncios nunca
  descarta un decode válido.

## Compatibilidad (no romper APK viejos)

- Modo por defecto **sombra**: `SPDECODE_ADS_SERVER_POLICY_MODE=shadow`
  (directiva y reportes activos, bloqueo nunca). `=enforce` activa la
  pausa deuda 10 / 1 hora; `=off` apaga todo. Compatibilidad:
  `SPDECODE_ADS_SERVER_POLICY_ENABLED=false` fuerza `off` y `=true`
  equivale a `enforce` si no hay modo explícito.
- Gate por versión: solo clientes con `versionCode >=
  SPDECODE_ADS_MIN_VERSION_CODE` (default **53**, primer build que conoce
  la op 31). APK viejos y llamantes V1 directos no reciben directiva ni
  bloqueo; siguen con pacing local hasta que V1 se retire. Ese es el
  bypass conocido y aceptado: no se puede exigir reporte a un cliente que
  no conoce la op 31.
- Orden de despliegue: **servidor primero** (migración 018 + código),
  después la app. La app nueva manda `accountToken` en Nur/server y el
  servidor viejo rechazaría esas formas exactas.
- Sin directiva (política apagada/servidor viejo/catálogo) la app se
  comporta exactamente como antes: pacing local 240 s / 12 al día.
  Con directiva, el servidor manda: `required=false` no muestra,
  `required=true` muestra saltando el pacing local (ya aplicado en
  servidor) y reporta los callbacks con el token vía outbox persistente.

## Umbrales configurables (defaults conservadores, decide Pedro)

| Env | Default | Significado |
|---|---|---|
| `SPDECODE_ADS_SERVER_POLICY_MODE` | `shadow` | `off`\|`shadow`\|`enforce` |
| `SPDECODE_ADS_MIN_VERSION_CODE` | `53` | primer cliente obligado |
| `SPDECODE_ADS_GRACE_DECODES` | `3` | decodes gratis iniciales sin anuncio |
| `SPDECODE_ADS_PACING_SECONDS` | `240` | mínimo entre anuncios requeridos |
| `SPDECODE_ADS_DAILY_CAP` | `12` | máximo de requeridos por día UTC |
| `SPDECODE_ADS_TOKEN_TTL_SECONDS` | `900` | ventana para reportar |
| `SPDECODE_ADS_MISSED_LIMIT` | `10` | deuda: misses seguidos antes de la pausa |
| `SPDECODE_ADS_COOLDOWN_SECONDS` | `3600` | pausa suave (1 hora) tras la deuda |

Los defaults replican el pacing local actual (240 s / 12) para que
activar esto no aumente la carga de anuncios; la gracia de 3 es nueva.

## Cuenta / créditos (opción 4): huecos corregidos

Ya era servidor: saldo y ledger (`credits.mjs`), grants por
webhook/gift/racha, reserva/completa/libera del análisis, premium desde
`entitlements`. Huecos cerrados en esta rama:

- `GET /api/account` exponía `adsFree.active` sin exigir email
  verificado; ahora el entitlement solo se honra con email verificado
  (igual que `requireAccount` y la política de anuncios) y el snapshot
  expone `emailVerified`.
- La caché de preflight de análisis en la app no tenía TTL y podía
  mostrar saldo/precio/`creditsPerAnalysis` viejos indefinidamente;
  ahora caduca a los 5 minutos (cachés legacy sin marca se tratan como
  caducadas). El servidor sigue re-decidiendo al iniciar el análisis.
- `accountToken` ahora viaja también en Nur/server (ver arriba).

## Límites honestos

- Sin verificación server-side de la red de anuncios (SSV de
  LevelPlay/Unity) ni Play Integrity obligatorio en el reporte, un
  cliente modificado puede falsificar reportes `displayed`. Esto sube el
  listón de "parchear un booleano en el APK" a "hablar el protocolo V2
  ligado y mentir de forma consistente", y hace que gracia/pacing/cap/
  premium sean del servidor; no es prueba de que un anuncio se renderizó.
- La identidad es el dispositivo (hash de la clave V2): reinstalar o
  cambiar de teléfono reinicia contadores; cerrar sesión no.
- `ads_state.account_id` se guarda sin FK para no acoplar el borrado de
  cuenta a la contabilidad de anuncios; es solo el último vínculo visto.

## Decisiones pendientes de Pedro

1. Cuándo pasar de sombra a `enforce`
   (`SPDECODE_ADS_SERVER_POLICY_MODE=enforce`), tras medir 7-14 días.
2. Umbrales ya decididos por Pedro: deuda 10, pausa 1 hora, sombra
   primero. Gracia 3, pacing 240 s, cap 12/día y TTL 15 min quedan como
   defaults de pacing, ajustables por env.
3. Confirmar que el primer build obligado es versionCode 53.
4. Si los catálogos (Nur/server-vpn) deben contar en una v2.
5. Si se quiere SSV de LevelPlay/Unity o Play Integrity en op 31 para
   cerrar la falsificación de reportes.
