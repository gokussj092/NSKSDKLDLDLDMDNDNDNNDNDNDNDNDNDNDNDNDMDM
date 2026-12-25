package com.ghostdeveloper.spdecode.cloud

/**
 * Packages that must never enter paid APK analysis. The rejection happens
 * in the app, at import time (stage 1), before any credit is reserved and
 * before anything is uploaded; the user only sees the prohibited message
 * when they actually import one of these applications. No list is shown
 * beforehand anywhere in the UI.
 *
 * Package names verified against the analysis dossiers in this repository:
 * HTTP Custom (analysis/xyz.easypro.httpcustom), Hex Tunnel
 * (analysis/com.hex.tunnel.jotchuast) and Hex Custom
 * (analysis/com.hex.custom.jotchuast).
 */
internal object AppAnalysisImportPolicy {
    private val PROHIBITED_PACKAGES = setOf(
        "xyz.easypro.httpcustom", // HTTP Custom
        "com.hex.tunnel.jotchuast", // Hex Tunnel
        "com.hex.custom.jotchuast", // Hex Custom
    )

    fun isProhibitedPackage(packageName: String?): Boolean =
        packageName?.trim()?.lowercase() in PROHIBITED_PACKAGES
}
