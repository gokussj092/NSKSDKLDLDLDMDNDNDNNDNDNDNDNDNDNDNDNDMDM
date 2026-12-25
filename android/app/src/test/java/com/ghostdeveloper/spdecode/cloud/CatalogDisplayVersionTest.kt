package com.ghostdeveloper.spdecode.cloud

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CatalogDisplayVersionTest {
    @Test fun shortEditionIsShown() {
        assertEquals("170", catalogDisplayVersionOrNull("170", 216083341))
        assertEquals("9", catalogDisplayVersionOrNull(" 9 "))
    }

    @Test fun internalRevisionIsNeverShown() {
        // The reported bug: CURRENT CAT 216083341 -> NEW CAT 216083341.
        assertNull(catalogDisplayVersionOrNull("216083341", 216083341))
        assertNull(catalogDisplayVersionOrNull("216083341"))
        assertNull(catalogDisplayVersionOrNull("170", 170))
    }

    @Test fun missingOrBogusShowsNoNumber() {
        assertNull(catalogDisplayVersionOrNull(null))
        assertNull(catalogDisplayVersionOrNull(""))
        assertNull(catalogDisplayVersionOrNull("0"))
        assertNull(catalogDisplayVersionOrNull("CAT 170"))
        assertNull(catalogDisplayVersionOrNull("10000"))
    }
}
