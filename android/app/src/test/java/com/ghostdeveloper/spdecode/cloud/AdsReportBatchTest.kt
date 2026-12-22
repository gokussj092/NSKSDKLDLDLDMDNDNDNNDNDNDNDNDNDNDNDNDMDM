package com.ghostdeveloper.spdecode.cloud

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Ads reports go out in batches, stop on rate limit, and only fall
 * back to single reports when the batch shape itself is rejected. */
class AdsReportBatchTest {
    private fun entry(index: Int) = AdsReportOutbox.Entry(
        token = "a".repeat(40) + index.toString().padStart(3, '0'),
        event = "displayed", reason = null, queuedAt = index.toLong(),
    )

    @Test fun backlogIsOneBatchRequest() = runBlocking {
        val entries = (0 until 40).map(::entry)
        val removed = mutableListOf<AdsReportOutbox.Entry>()
        val batchSizes = mutableListOf<Int>()
        var singles = 0
        val result = flushAdsReportEntries(entries, { removed.add(it) },
            sendBatch = { batchSizes.add(it.size) },
            sendSingle = { singles++ })
        assertEquals(listOf(32, 8), batchSizes)
        assertEquals(0, singles)
        assertEquals(40, result.delivered)
        assertEquals(entries, removed)
        assertNull(result.rateLimitedRetryAfterMillis)
    }

    @Test fun rateLimitStopsEverythingAndKeepsQueue() = runBlocking {
        val entries = (0 until 5).map(::entry)
        val removed = mutableListOf<AdsReportOutbox.Entry>()
        var singles = 0
        val result = flushAdsReportEntries(entries, { removed.add(it) },
            sendBatch = {
                throw CloudDecodeClient.Failure(
                    "RATE_LIMITED", 429, retryAfterMillis = 120_000L)
            },
            sendSingle = { singles++ })
        assertEquals(0, result.delivered)
        assertEquals(0, singles)
        assertTrue(removed.isEmpty())
        assertEquals(120_000L, result.rateLimitedRetryAfterMillis)
    }

    @Test fun batchRejectionFallsBackToSinglesAndDropsPoison() = runBlocking {
        val entries = (0 until 3).map(::entry)
        val removed = mutableListOf<AdsReportOutbox.Entry>()
        val result = flushAdsReportEntries(entries, { removed.add(it) },
            sendBatch = {
                throw CloudDecodeClient.Failure("INVALID_REQUEST", 400)
            },
            sendSingle = { entry ->
                if (entry == entries[1]) throw CloudDecodeClient.Failure(
                    "INVALID_REFERENCE", 404)
            })
        // Two delivered, the definitively rejected one dropped, and
        // nothing left blocking the queue.
        assertEquals(2, result.delivered)
        assertEquals(entries, removed)
    }

    @Test fun transientFailureKeepsEntriesWithoutSingles() = runBlocking {
        val entries = (0 until 3).map(::entry)
        val removed = mutableListOf<AdsReportOutbox.Entry>()
        var singles = 0
        val result = flushAdsReportEntries(entries, { removed.add(it) },
            sendBatch = {
                throw CloudDecodeClient.Failure("SERVICE_UNAVAILABLE", 503)
            },
            sendSingle = { singles++ })
        assertEquals(0, result.delivered)
        assertEquals(0, singles)
        assertTrue(removed.isEmpty())
    }
}
