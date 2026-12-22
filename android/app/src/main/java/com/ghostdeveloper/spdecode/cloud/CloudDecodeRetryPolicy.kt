package com.ghostdeveloper.spdecode.cloud

/**
 * Transient-503 retry policy for decode operations.
 *
 * Only a 503 whose code proves the failure is temporary (service /
 * engine / provider momentarily unavailable or busy) is retried, at
 * most [MAX_RETRIES] times with short backoff. A 503 that declares a
 * durable state (maintenance, disabled, not configured), any other
 * HTTP status, credential/integrity/rate-limit answers and unknown
 * codes are never retried: the user sees the distinct message for
 * that code instead of waiting on a request that cannot succeed.
 * If the server asks for a longer wait than [MAX_WAIT_MILLIS], the
 * failure is surfaced at once rather than blocking the user.
 */
internal object CloudDecodeRetryPolicy {
    const val MAX_RETRIES=3
    const val MAX_WAIT_MILLIS=5_000L

    private val TRANSIENT_CODES=setOf(
        "SERVICE_UNAVAILABLE",
        "ENGINE_UNAVAILABLE",
        "REMOTE_PROVIDER_UNAVAILABLE",
        "SERVICE_BUSY",
        "PROVIDER_BUSY",
    )

    fun isTransient(code:String,httpStatus:Int):Boolean =
        httpStatus==503 && code in TRANSIENT_CODES

    fun shouldRetry(code:String,httpStatus:Int,retriesDone:Int,
                    retryAfterMillis:Long=0L):Boolean =
        retriesDone<MAX_RETRIES && isTransient(code,httpStatus) &&
            retryAfterMillis<=MAX_WAIT_MILLIS

    /** Backoff before retry number [retriesDone]+1 (0-based count). */
    fun backoffMillis(retriesDone:Int,retryAfterMillis:Long=0L):Long {
        val exponential=750L*(1L shl retriesDone.coerceIn(0,MAX_RETRIES-1))
        return maxOf(exponential,retryAfterMillis).coerceAtMost(MAX_WAIT_MILLIS)
    }
}
