package com.ghostdeveloper.spdecode

import org.junit.Assert.assertEquals
import org.junit.Test

class AdsDirectivePolicyTest {
    private val token="a".repeat(43)

    @Test fun noDirectiveKeepsLegacyLocalPacing() {
        assertEquals(AdsDirectivePolicy.Action.LEGACY,
            AdsDirectivePolicy.action(null,false))
        assertEquals(AdsDirectivePolicy.Action.LEGACY,
            AdsDirectivePolicy.action(null,true))
    }

    @Test fun serverNotRequiredNeverShows() {
        for(reason in listOf("grace","pacing","daily_cap","premium","pending_report")) {
            assertEquals(reason,AdsDirectivePolicy.Action.SKIP,
                AdsDirectivePolicy.action(
                    AdsDirective(required=false,reason=reason),false))
        }
    }

    @Test fun serverRequiredShowsUnlessPremiumChangedLocally() {
        val directive=AdsDirective(required=true,token=token,reason="decode")
        assertEquals(AdsDirectivePolicy.Action.SHOW,
            AdsDirectivePolicy.action(directive,false))
        assertEquals(AdsDirectivePolicy.Action.SKIP_PREMIUM,
            AdsDirectivePolicy.action(directive,true))
    }

    @Test fun requiredWithoutTokenFallsBackToLegacy() {
        assertEquals(AdsDirectivePolicy.Action.LEGACY,
            AdsDirectivePolicy.action(AdsDirective(required=true),false))
    }
}
