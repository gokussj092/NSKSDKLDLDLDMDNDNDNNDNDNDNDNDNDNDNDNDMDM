package com.ghostdeveloper.spdecode.cloud

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppAnalysisImportPolicyTest {
    @Test fun prohibitedAppsAreRejectedAtImport() {
        assertTrue(AppAnalysisImportPolicy.isProhibitedPackage("xyz.easypro.httpcustom"))
        assertTrue(AppAnalysisImportPolicy.isProhibitedPackage("com.hex.tunnel.jotchuast"))
        assertTrue(AppAnalysisImportPolicy.isProhibitedPackage("com.hex.custom.jotchuast"))
        assertTrue(AppAnalysisImportPolicy.isProhibitedPackage(" XYZ.EasyPro.HttpCustom "))
    }

    @Test fun otherAppsPass() {
        assertFalse(AppAnalysisImportPolicy.isProhibitedPackage("com.example.vpn"))
        assertFalse(AppAnalysisImportPolicy.isProhibitedPackage("xyz.easypro.httpcustom.lite"))
        assertFalse(AppAnalysisImportPolicy.isProhibitedPackage(null))
        assertFalse(AppAnalysisImportPolicy.isProhibitedPackage(""))
    }
}
