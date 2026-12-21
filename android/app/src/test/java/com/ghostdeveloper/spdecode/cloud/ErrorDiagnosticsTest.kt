package com.ghostdeveloper.spdecode.cloud

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Test

class ErrorDiagnosticsTest {
    @Test fun onlyAllowlistedEnumsAndSlugsTravel() {
        assertEquals("files", ErrorDiagnostics.sanitizeSection("files"))
        assertEquals("other", ErrorDiagnostics.sanitizeSection("Mi Archivo.hc"))
        assertEquals("cloud", ErrorDiagnostics.sanitizeKind("cloud"))
        assertEquals("other", ErrorDiagnostics.sanitizeKind("https://x/y"))
        assertEquals("mm-tunnel", ErrorDiagnostics.sanitizeSlug("MM-Tunnel"))
        assertEquals("unknown", ErrorDiagnostics.sanitizeSlug("nombre con espacios"))
        assertEquals("unknown", ErrorDiagnostics.sanitizeSlug(null))
        assertEquals("RATE_LIMITED", ErrorDiagnostics.sanitizeCode("rate_limited"))
        assertEquals("APP_ERROR", ErrorDiagnostics.sanitizeCode("hubo un error!!"))
    }

    @Test fun exactCodesAreKeptAndFreeTextNeverTravels() {
        assertEquals(
            "ENCRYPTED_FIELDS_PENDING",
            ErrorDiagnostics.codeFor(
                CloudDecodeClient.Failure("ENCRYPTED_FIELDS_PENDING", 422),
                "DECODE_ERROR",
            ),
        )
        assertEquals(
            "CLOUD_PARTIAL_RESULT_REJECTED",
            ErrorDiagnostics.codeFor(
                IOException("CLOUD_PARTIAL_RESULT_REJECTED"),
                "DECODE_ERROR",
            ),
        )
        assertEquals(
            "SAVE_ERROR",
            ErrorDiagnostics.codeFor(IOException("disk full at /data/x"), "SAVE_ERROR"),
        )
        assertEquals(
            "VALIDATION_ERROR",
            ErrorDiagnostics.codeFor(IllegalStateException("bad"), "DECODE_ERROR"),
        )
        assertEquals(
            "INTEGRITY_REJECTED",
            ErrorDiagnostics.codeFor(SecurityException("tampered"), "DECODE_ERROR"),
        )
    }
}
