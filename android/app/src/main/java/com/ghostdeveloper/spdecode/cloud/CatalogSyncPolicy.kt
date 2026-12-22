package com.ghostdeveloper.spdecode.cloud

/**
 * Pure decisions for catalog/sync request reduction. No Android types, so
 * the JVM unit tests pin the protocol without a device.
 *
 * Normal catalog route is ONE legacy op-10 request: knownVersion=0 forces
 * fresh availability/method metadata (the server only answers "unchanged"
 * for an exact knownVersion match, which would keep serving the old
 * copy's enabled/maintenance flags), while knownIconSha256 declares the
 * icons already hash-verified in the vault so only missing icons travel.
 * The chunked snapshot route (~one request per icon) is compatibility
 * fallback only: explicit user choice, or the op-10 route failing with a
 * route/server error. Auth/integrity failures never fall back.
 */
internal object CatalogSyncPolicy {
    /** Chunked only when explicitly chosen; never the default route. */
    fun useChunks(explicitChoice: Boolean?, storedPreference: Boolean): Boolean =
        explicitChoice ?: storedPreference

    /** Route/server failures may try the other route once. */
    fun routeFallbackEligible(code: String, httpStatus: Int): Boolean =
        code.startsWith("CATALOG_") ||
            httpStatus in setOf(404, 409, 410, 413, 429, 500, 502, 503, 504)

    /** A persisted cloud session is reusable only with expiry headroom. */
    fun sessionReusable(expiresAtMillis: Long, nowMillis: Long): Boolean =
        expiresAtMillis - nowMillis > SESSION_EXPIRY_MARGIN_MS

    const val SESSION_EXPIRY_MARGIN_MS = 60_000L

    /** Preflight cache is real but short: availability is never old copy. */
    const val PREFLIGHT_CACHE_TTL_MS = 60_000L

    fun preflightCacheFresh(cachedAtMillis: Long, nowMillis: Long): Boolean =
        cachedAtMillis > 0L && nowMillis - cachedAtMillis in 0..PREFLIGHT_CACHE_TTL_MS

    /**
     * Push registration dedupe: same token+account hash registers at most
     * once per interval; a rotated token or account change registers now.
     */
    const val PUSH_REGISTRATION_INTERVAL_MS = 24L * 60 * 60 * 1000

    fun shouldRegisterPush(
        lastHash: String?,
        lastAtMillis: Long,
        hash: String,
        nowMillis: Long,
        force: Boolean = false,
    ): Boolean = force || lastHash != hash ||
        nowMillis - lastAtMillis !in 0 until PUSH_REGISTRATION_INTERVAL_MS
}
