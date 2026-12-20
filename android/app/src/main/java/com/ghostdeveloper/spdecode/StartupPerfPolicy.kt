package com.ghostdeveloper.spdecode

/**
 * Pure startup-performance decisions, kept testable without Android.
 * History and catalog loading must never extend the branded splash:
 * the splash keeps its exact previous minimum and everything else
 * fills in behind Home.
 */
internal object StartupPerfPolicy {
    const val SPLASH_MIN_MILLIS = 1600L

    /** Remaining splash time; history load is not an input on purpose. */
    fun splashRemainingMillis(elapsedMillis: Long): Long =
        (SPLASH_MIN_MILLIS - elapsedMillis).coerceAtLeast(0L)

    /** Retention expiry from an already-loaded metadata scan. */
    fun expiredIds(
        records: List<Triple<String, Long, Boolean>>,
        cutoffMillis: Long,
    ): Set<String> = records
        .filter { (_, savedAt, favorite) -> !favorite && savedAt < cutoffMillis }
        .map { it.first }
        .toSet()

    /** Room index is rewritten only when its content actually changed. */
    fun indexNeedsRewrite(
        current: List<Pair<String, Long>>,
        desired: List<Pair<String, Long>>,
    ): Boolean = current != desired
}
