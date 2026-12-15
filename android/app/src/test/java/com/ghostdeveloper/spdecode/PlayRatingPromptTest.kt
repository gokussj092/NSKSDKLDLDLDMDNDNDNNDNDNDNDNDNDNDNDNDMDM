package com.ghostdeveloper.spdecode

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayRatingPromptTest {
    private val day = 24L * 60 * 60 * 1000

    @Test fun notBeforeEnoughSuccessfulDecodes() {
        assertFalse(PlayRatingPrompt.isEligible(2, 0, 0L, false, 100 * day))
        assertTrue(PlayRatingPrompt.isEligible(3, 0, 0L, false, 100 * day))
    }

    @Test fun neverAfterUserChoseToRate() {
        assertFalse(PlayRatingPrompt.isEligible(50, 0, 0L, true, 100 * day))
    }

    @Test fun notNowReschedulesDaysAndMoreDecodes() {
        val promptedAt = 10 * day
        // Inside the cooldown, even with many new successes.
        assertFalse(PlayRatingPrompt.isEligible(20, 3, promptedAt, false, promptedAt + 6 * day))
        // After the cooldown but without enough new successful decodes.
        assertFalse(PlayRatingPrompt.isEligible(5, 3, promptedAt, false, promptedAt + 8 * day))
        // After the cooldown and enough new successful decodes.
        assertTrue(PlayRatingPrompt.isEligible(6, 3, promptedAt, false, promptedAt + 8 * day))
    }
}
