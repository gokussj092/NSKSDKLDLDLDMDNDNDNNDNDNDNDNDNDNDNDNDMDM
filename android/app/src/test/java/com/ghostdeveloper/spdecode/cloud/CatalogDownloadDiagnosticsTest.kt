package com.ghostdeveloper.spdecode.cloud

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CatalogDownloadDiagnosticsTest {
    @Test fun adBlockPrivateDnsIsDetectedButNeverBlocks() {
        assertTrue(CatalogDownloadDiagnostics
            .classifyPrivateDns(true, "dns.adguard-dns.com").adBlockSuspected)
        assertTrue(CatalogDownloadDiagnostics
            .classifyPrivateDns(true, "abc123.dns.nextdns.io").adBlockSuspected)
        assertTrue(CatalogDownloadDiagnostics
            .classifyPrivateDns(true, "x.controld.com").adBlockSuspected)
        // Ordinary private DNS (Cloudflare/Google/Quad9) is not ad-blocking.
        assertFalse(CatalogDownloadDiagnostics
            .classifyPrivateDns(true, "one.one.one.one").adBlockSuspected)
        assertFalse(CatalogDownloadDiagnostics
            .classifyPrivateDns(true, "dns.google").adBlockSuspected)
        assertFalse(CatalogDownloadDiagnostics
            .classifyPrivateDns(false, "dns.adguard-dns.com").active)
    }

    @Test fun everyFailureGetsAStableSanitizedCodeAndStage() {
        assertEquals("RATE_LIMITED", CatalogDownloadDiagnostics
            .errorCode(CloudDecodeClient.Failure("RATE_LIMITED", 429)))
        assertEquals("CATALOG_NETWORK_ERROR", CatalogDownloadDiagnostics
            .errorCode(IOException("socket closed")))
        assertEquals("CATALOG_VALIDATION_ERROR", CatalogDownloadDiagnostics
            .errorCode(IllegalArgumentException("bad manifest")))
        assertEquals("session", CatalogDownloadDiagnostics
            .stage(0L, -1L, verifying = false, IOException()))
        assertEquals("manifest", CatalogDownloadDiagnostics
            .stage(0L, 100L, verifying = false, IOException()))
        assertEquals("chunk", CatalogDownloadDiagnostics
            .stage(50L, 100L, verifying = false, IOException()))
        assertEquals("validation", CatalogDownloadDiagnostics
            .stage(100L, 100L, verifying = true, IOException()))
    }
}
