package com.ghostdeveloper.spdecode.cloud

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CloudDecodeRetryPolicyTest {
    @Test fun transient503IsRetriedUpToThreeTimes() {
        for (code in listOf("SERVICE_UNAVAILABLE", "ENGINE_UNAVAILABLE",
                "REMOTE_PROVIDER_UNAVAILABLE", "SERVICE_BUSY", "PROVIDER_BUSY")) {
            assertTrue(code, CloudDecodeRetryPolicy.shouldRetry(code, 503, 0))
            assertTrue(code, CloudDecodeRetryPolicy.shouldRetry(code, 503, 2))
            assertFalse(code, CloudDecodeRetryPolicy.shouldRetry(code, 503, 3))
        }
    }

    @Test fun durableOrUnknownFailuresAreNeverRetried() {
        // Durable 503 states surface at once with their own message.
        for (code in listOf("SERVICE_MAINTENANCE", "SERVICE_DISABLED",
                "REMOTE_NOT_CONFIGURED", "INTEGRITY_UNAVAILABLE",
                "SOMETHING_ELSE")) {
            assertFalse(code, CloudDecodeRetryPolicy.shouldRetry(code, 503, 0))
        }
        // Only 503: credentials, rate limits and server errors differ.
        assertFalse(CloudDecodeRetryPolicy.shouldRetry("PASSWORD_REQUIRED", 401, 0))
        assertFalse(CloudDecodeRetryPolicy.shouldRetry("RATE_LIMITED", 429, 0))
        assertFalse(CloudDecodeRetryPolicy.shouldRetry("SERVICE_UNAVAILABLE", 500, 0))
        assertFalse(CloudDecodeRetryPolicy.shouldRetry("SERVICE_UNAVAILABLE", 502, 0))
    }

    @Test fun longServerWaitSurfacesInsteadOfBlockingTheUser() {
        assertFalse(CloudDecodeRetryPolicy.shouldRetry(
            "SERVICE_UNAVAILABLE", 503, 0, retryAfterMillis = 60_000L))
        assertTrue(CloudDecodeRetryPolicy.shouldRetry(
            "SERVICE_UNAVAILABLE", 503, 0, retryAfterMillis = 2_000L))
        assertEquals(750L, CloudDecodeRetryPolicy.backoffMillis(0))
        assertEquals(1_500L, CloudDecodeRetryPolicy.backoffMillis(1))
        assertEquals(3_000L, CloudDecodeRetryPolicy.backoffMillis(2))
        assertEquals(2_000L, CloudDecodeRetryPolicy.backoffMillis(0, 2_000L))
    }
}
