package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/** Every unavailable/busy/disabled state keeps its own user text;
 * none of them collapses into one generic "service disabled". */
class CloudUserErrorsTest {
    private fun resource(code: String, status: Int): Int =
        CloudUserErrors.resourceId(CloudDecodeClient.Failure(code, status), null)

    @Test fun unavailableStatesHaveDistinctTexts() {
        val expected = mapOf(
            "SERVICE_UNAVAILABLE" to R.string.cloud_failure_unavailable,
            "ENGINE_UNAVAILABLE" to R.string.cloud_failure_engine_unavailable,
            "REMOTE_NOT_CONFIGURED" to R.string.cloud_failure_remote_not_configured,
            "REMOTE_PROVIDER_UNAVAILABLE" to
                R.string.cloud_failure_remote_provider_unavailable,
            "SERVICE_BUSY" to R.string.cloud_failure_service_busy,
            "SERVICE_DISABLED" to R.string.cloud_failure_disabled,
            "SERVICE_MAINTENANCE" to R.string.cloud_failure_maintenance,
            "INTERNAL_ERROR" to R.string.cloud_failure_internal,
            "BAD_GATEWAY" to R.string.cloud_failure_bad_gateway,
            "INTEGRITY_UNAVAILABLE" to R.string.cloud_failure_integrity,
        )
        for ((code, id) in expected) assertEquals(code, id, resource(code, 503))
        assertEquals(expected.size, expected.values.toSet().size)
    }

    @Test fun unknownServerErrorsStillDifferByStatus() {
        assertEquals(R.string.cloud_failure_internal, resource("UNKNOWN_X", 500))
        assertEquals(R.string.cloud_failure_bad_gateway, resource("UNKNOWN_X", 502))
        assertEquals(R.string.cloud_failure_unavailable, resource("UNKNOWN_X", 503))
        assertEquals(R.string.cloud_failure_timeout, resource("UNKNOWN_X", 504))
        assertNotEquals(resource("FORBIDDEN", 403), resource("NOT_FOUND", 404))
        assertNotEquals(resource("RATE_LIMITED", 429), resource("AD_REQUIRED", 429))
    }
}
