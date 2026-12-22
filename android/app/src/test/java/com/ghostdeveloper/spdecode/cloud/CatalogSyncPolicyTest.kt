package com.ghostdeveloper.spdecode.cloud

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CatalogSyncPolicyTest {
    @Test fun chunkedRouteIsNeverTheDefault() {
        // Normal route: one differential op-10 request.
        assertFalse(CatalogSyncPolicy.useChunks(null, false))
        // Explicit user choice / explicit caller request still honoured.
        assertTrue(CatalogSyncPolicy.useChunks(null, true))
        assertTrue(CatalogSyncPolicy.useChunks(true, false))
        assertFalse(CatalogSyncPolicy.useChunks(false, true))
    }

    @Test fun onlyRouteAndServerFailuresFallBack() {
        assertTrue(CatalogSyncPolicy.routeFallbackEligible("CATALOG_CHUNKS_UNSUPPORTED", 404))
        assertTrue(CatalogSyncPolicy.routeFallbackEligible("SERVICE_UNAVAILABLE", 503))
        assertTrue(CatalogSyncPolicy.routeFallbackEligible("RATE_LIMITED", 429))
        // Auth/integrity/consent failures fail closed on both routes.
        assertFalse(CatalogSyncPolicy.routeFallbackEligible("UNAUTHORIZED", 401))
        assertFalse(CatalogSyncPolicy.routeFallbackEligible("INTEGRITY_REJECTED", 403))
        assertFalse(CatalogSyncPolicy.routeFallbackEligible("LEGAL_CONSENT_REQUIRED", 403))
        assertFalse(CatalogSyncPolicy.routeFallbackEligible("INVALID_REQUEST", 400))
    }

    @Test fun persistedSessionNeedsExpiryHeadroom() {
        val now = 1_000_000L
        assertTrue(CatalogSyncPolicy.sessionReusable(now + 120_000L, now))
        assertFalse(CatalogSyncPolicy.sessionReusable(now + 60_000L, now))
        assertFalse(CatalogSyncPolicy.sessionReusable(now - 1L, now))
        assertFalse(CatalogSyncPolicy.sessionReusable(0L, now))
    }

    @Test fun preflightCacheIsShortLived() {
        val now = 1_000_000L
        assertTrue(CatalogSyncPolicy.preflightCacheFresh(now - 59_000L, now))
        assertFalse(CatalogSyncPolicy.preflightCacheFresh(now - 61_000L, now))
        assertFalse(CatalogSyncPolicy.preflightCacheFresh(0L, now))
        assertFalse(CatalogSyncPolicy.preflightCacheFresh(now + 1L, now))
    }

    @Test fun pushRegistrationIsDedupedPerTokenAndAccount() {
        val now = 100_000_000L
        assertTrue(CatalogSyncPolicy.shouldRegisterPush(null, 0L, "hash-a", now))
        assertFalse(CatalogSyncPolicy.shouldRegisterPush("hash-a", now - 1_000L, "hash-a", now))
        // Rotated token or account change registers immediately.
        assertTrue(CatalogSyncPolicy.shouldRegisterPush("hash-a", now - 1_000L, "hash-b", now))
        // Same hash registers again after the interval.
        assertTrue(CatalogSyncPolicy.shouldRegisterPush(
            "hash-a", now - CatalogSyncPolicy.PUSH_REGISTRATION_INTERVAL_MS, "hash-a", now))
        assertTrue(CatalogSyncPolicy.shouldRegisterPush(
            "hash-a", now - 1_000L, "hash-a", now, force = true))
    }
}
