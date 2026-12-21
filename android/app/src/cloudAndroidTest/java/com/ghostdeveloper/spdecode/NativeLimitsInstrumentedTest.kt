package com.ghostdeveloper.spdecode

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Native opaque bridge: limits and reserved-name policy live in libp7x2. */
@RunWith(AndroidJUnit4::class)
class NativeLimitsInstrumentedTest {
    @Test fun limitsByOpaqueCode() {
        assertEquals(500, NativeProfileRules.l(1))
        assertEquals(1024, NativeProfileRules.l(2))
        assertEquals(256, NativeProfileRules.l(3))
        assertEquals(250000, NativeProfileRules.l(10))
        assertEquals(4 * 1024 * 1024, NativeProfileRules.l(11))
        assertEquals(-1, NativeProfileRules.l(999))
    }

    @Test fun reservedUsernamesRejected() {
        assertFalse(NativeProfileRules.validUsername("admin"))
        assertFalse(NativeProfileRules.validUsername("support"))
        assertFalse(NativeProfileRules.validUsername("system"))
        assertTrue(NativeProfileRules.validUsername("ghost_user1"))
        assertTrue(NativeProfileRules.validDisplayName("Ghost"))
        assertFalse(NativeProfileRules.validDisplayName(""))
    }
}
