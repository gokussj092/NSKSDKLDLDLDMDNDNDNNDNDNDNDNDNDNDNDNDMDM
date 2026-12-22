package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

/** Display/transfer rules shared by the screen and durable upload worker. */
internal object HarnessPresentation {
    val TRANSFER_PREFS get() = Q3.d(41,9,252,210,181,154,112,86,127,18,241,219,175,129,99,76,103,26,241,201,165)
    const val TRANSFER_KEY = "download-by-chunks"

    fun text(value: String?): String? = value?.trim()?.takeUnless {
        it.isEmpty() || it.equals("null", ignoreCase = true)
    }

    fun name(appName: String?, filename: String?, packageName: String?): String =
        text(appName) ?: text(filename)?.substringAfterLast('/')
            ?.replace(Regex("(?i)\\.apks?$"), "")?.takeIf { it.isNotBlank() }
            ?: text(packageName) ?: "APK"

    // Chunked transfers send the next encrypted frame immediately too: the
    // former 4.5 s pause between chunks only slowed the upload (a 150 MB APK
    // paid ~5 minutes of pure waiting). The V2 protocol still limits each
    // frame to 2 MiB and both modes keep checkpoints; backpressure comes
    // from the server ack of each chunk, not from an artificial delay.
    fun pauseMillis(chunked: Boolean): Long = 0L

    fun stage(status: String?, phase: String?): String = when (status) {
        "COMPLETED", "COMPLETED_PARTIAL", "FAILED", "REJECTED", "EXPIRED" -> status
        "UPLOADING" -> "UPLOADING"
        "UPLOADED" -> "VALIDATING"
        "QUEUED_FOR_ANALYSIS" -> "QUEUED"
        "AWAITING_HUMAN" -> "REVIEW"
        else -> when (phase) {
            "APK_METADATA_INSPECTION" -> "METADATA"
            "DEX_BYTECODE_INSPECTION", "DEX_RECOVERY", "CODE_DECOMPILATION" -> "CODE"
            "BINARY_ANALYSIS", "NATIVE_LIBRARY_INSPECTION" -> "NATIVE"
            "CRYPTO_EVIDENCE_CORRELATION", "METHOD_DECODING" -> "METHODS"
            "CATALOG_BUILDING", "CATALOG_CANDIDATE_FOUND" -> "CATALOG"
            "REPORT_PREPARATION", "REPORT_READY", "RESULT_PREPARATION" -> "RESULTS"
            "COMPONENT_INSPECTION", "COMPONENTS_INSPECTED", "PACKAGE_VALIDATION", "PACKAGE_VALIDATED" -> "VALIDATING"
            else -> if (status == "ANALYZING") "ANALYZING" else "PREPARING"
        }
    }
}
