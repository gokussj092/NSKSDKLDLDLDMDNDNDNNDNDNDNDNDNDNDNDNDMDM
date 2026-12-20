package com.ghostdeveloper.spdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StartupPerfPolicyTest {
    @Test fun splashKeepsItsMinimumAndNeverWaitsForHistory() {
        // Splash minimum is unchanged (1600 ms) and depends only on
        // elapsed time: a slow history can no longer extend it.
        assertEquals(1600L, StartupPerfPolicy.splashRemainingMillis(0L))
        assertEquals(600L, StartupPerfPolicy.splashRemainingMillis(1000L))
        assertEquals(0L, StartupPerfPolicy.splashRemainingMillis(1600L))
        assertEquals(0L, StartupPerfPolicy.splashRemainingMillis(5000L))
    }

    @Test fun retentionExpiryUsesTheSingleScanAndSparesFavorites() {
        val records = listOf(
            Triple("old", 100L, false),
            Triple("old-favorite", 100L, true),
            Triple("new", 900L, false),
        )
        assertEquals(setOf("old"), StartupPerfPolicy.expiredIds(records, 500L))
        assertTrue(StartupPerfPolicy.expiredIds(records, 50L).isEmpty())
    }

    @Test fun roomIndexRewritesOnlyWhenContentChanged() {
        val rows = listOf("a" to 2L, "b" to 1L)
        assertFalse(StartupPerfPolicy.indexNeedsRewrite(rows, rows.toList()))
        assertTrue(StartupPerfPolicy.indexNeedsRewrite(rows, listOf("a" to 2L)))
        assertTrue(StartupPerfPolicy.indexNeedsRewrite(emptyList(), rows))
    }
}
