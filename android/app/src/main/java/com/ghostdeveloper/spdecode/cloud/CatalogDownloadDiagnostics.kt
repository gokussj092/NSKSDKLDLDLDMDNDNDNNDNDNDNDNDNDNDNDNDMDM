package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import com.ghostdeveloper.spdecode.BuildConfig
import java.io.IOException
import org.json.JSONArray
import org.json.JSONObject

/**
 * Catalog-download failure reporting + private-DNS detection.
 *
 * Every failed catalog download (first install with no catalog, manual
 * update, automatic/background update) is queued locally first and then
 * sent to the server diagnostics store, so a failure that also breaks the
 * session (rate limit, attestation, private-DNS filtering) is still
 * reported on the next successful session instead of being lost. Only
 * sanitized fields travel: stage, error code, HTTP status, exception
 * class, app/Android versions, byte counts and whether an ad-blocking
 * private DNS was active. The private-DNS hostname itself, IPs, tokens
 * and file names are never sent.
 *
 * Private DNS is only *detected and warned about*: it never blocks the
 * download by itself and no existing protection (attestation, rate
 * limits, session checks) is weakened because of it. An ad-blocking
 * private DNS hurts the app (ads and sometimes the catalog endpoints),
 * so the user is told to turn it off, but the transfer still runs.
 */
internal object CatalogDownloadDiagnostics {
    private val PREFS get() = Q3.d(41,9,252,210,181,154,112,86,127,18,241,219,175,129,99,76,103,13,225,198,161,139,107,80,54,8,227,236)
    private const val QUEUE = "pending-reports"
    private const val MAX_QUEUED = 20

    /** Known ad-blocking / filtering private-DNS providers (DoT hostnames). */
    private val adBlockDnsSuffixes = listOf(
        "adguard-dns.com", "adguard.com", "dns.nextdns.io", "controld.com",
        "adblock.dns.mullvad.net", "base.dns.mullvad.net", "extended.dns.mullvad.net",
        "family.dns.mullvad.net", "all.dns.mullvad.net", "dns.aa.net.uk",
        "dot.ffmuc.net", "dns.digitale-gesellschaft.ch", "ibksturm.synology.me",
    )
    private val adBlockDnsKeywords = listOf("adguard", "nextdns", "controld", "adblock", "pihole", "blocklist")

    data class PrivateDns(val active: Boolean, val adBlockSuspected: Boolean)

    /** Pure classification, unit-tested; [serverName] never leaves the device. */
    fun classifyPrivateDns(active: Boolean, serverName: String?): PrivateDns {
        if (!active) return PrivateDns(active = false, adBlockSuspected = false)
        val host = serverName?.trim()?.lowercase()?.trimEnd('.').orEmpty()
        val suspected = host.isNotEmpty() && (
            adBlockDnsSuffixes.any { host == it || host.endsWith(".$it") } ||
                adBlockDnsKeywords.any { host.contains(it) })
        return PrivateDns(active = true, adBlockSuspected = suspected)
    }

    fun privateDns(context: Context): PrivateDns {
        if (Build.VERSION.SDK_INT < 28) return PrivateDns(active = false, adBlockSuspected = false)
        return try {
            val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val properties = manager?.activeNetwork?.let { manager.getLinkProperties(it) }
            classifyPrivateDns(
                properties?.isPrivateDnsActive == true,
                properties?.privateDnsServerName,
            )
        } catch (_: Exception) {
            PrivateDns(active = false, adBlockSuspected = false)
        }
    }

    /** Stable sanitized code for any failure, shown in the dialog and reported. */
    fun errorCode(error: Throwable): String = when (error) {
        is CloudDecodeClient.Failure -> error.code
        is kotlinx.coroutines.TimeoutCancellationException -> "CATALOG_DOWNLOAD_TIMEOUT"
        is IOException -> when {
            error.message?.contains("CLOUD_", ignoreCase = true) == true ->
                error.message!!.uppercase().filter { it.isLetterOrDigit() || it == '_' }.take(50)
            else -> "CATALOG_NETWORK_ERROR"
        }
        is OutOfMemoryError -> "CATALOG_OUT_OF_MEMORY"
        is IllegalArgumentException, is IllegalStateException -> "CATALOG_VALIDATION_ERROR"
        else -> "CATALOG_DOWNLOAD_ERROR"
    }

    /**
     * Stage the failure happened in, derived from transfer progress:
     * nothing received yet means session/admission or manifest; bytes in
     * flight means chunks/legacy body; verifying means local validation,
     * cache write or install of the downloaded snapshot.
     */
    fun stage(received: Long, total: Long, verifying: Boolean, error: Throwable): String = when {
        verifying -> "validation"
        error is OutOfMemoryError -> "cache"
        received <= 0L && total < 0L -> "session"
        received <= 0L -> "manifest"
        else -> "chunk"
    }

    private fun report(
        context: Context,
        error: Throwable,
        stage: String,
        received: Long,
        total: Long,
        previousVersion: Int,
        targetVersion: Int,
        automatic: Boolean,
        attempt: Int,
    ): JSONObject {
        val dns = privateDns(context)
        return JSONObject()
            .put("type", "catalog-download")
            .put("stage", stage)
            .put("code", errorCode(error))
            .put("status", (error as? CloudDecodeClient.Failure)?.httpStatus ?: 0)
            .put("exception", error.javaClass.simpleName.take(48))
            .put("appVersion", BuildConfig.VERSION_NAME)
            .put("versionCode", BuildConfig.VERSION_CODE)
            .put("sdk", Build.VERSION.SDK_INT)
            .put("receivedBytes", received.coerceAtLeast(0L))
            .put("totalBytes", total)
            .put("previousCatalogVersion", previousVersion.coerceAtLeast(0))
            .put("targetCatalogVersion", targetVersion.coerceAtLeast(0))
            .put("automatic", automatic)
            .put("attempt", attempt.coerceIn(0, 99))
            .put("privateDnsActive", dns.active)
            .put("privateDnsAdBlock", dns.adBlockSuspected)
    }

    /** Queue first (survives process death / broken session), then try to send. */
    suspend fun recordAndFlush(
        context: Context,
        client: CloudDecodeClient,
        error: Throwable,
        stage: String,
        received: Long,
        total: Long,
        previousVersion: Int,
        targetVersion: Int,
        automatic: Boolean,
        attempt: Int,
    ) {
        try {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val queue = try {
                JSONArray(prefs.getString(QUEUE, "[]"))
            } catch (_: Exception) { JSONArray() }
            queue.put(report(context, error, stage, received, total,
                previousVersion, targetVersion, automatic, attempt))
            val trimmed = JSONArray()
            for (i in maxOf(0, queue.length() - MAX_QUEUED) until queue.length()) {
                trimmed.put(queue.getJSONObject(i))
            }
            prefs.edit().putString(QUEUE, trimmed.toString()).apply()
        } catch (_: Exception) { /* Diagnostics must never break the transfer. */ }
        flush(context, client)
    }

    /** Send queued reports; anything the server rejects/never sees stays queued. */
    suspend fun flush(context: Context, client: CloudDecodeClient) {
        try {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val queue = try {
                JSONArray(prefs.getString(QUEUE, "[]"))
            } catch (_: Exception) { JSONArray() }
            if (queue.length() == 0) return
            val remaining = JSONArray()
            for (i in 0 until queue.length()) {
                val item = queue.getJSONObject(i)
                try {
                    client.reportCatalogDownloadError(item)
                } catch (_: Exception) {
                    remaining.put(item)
                }
            }
            prefs.edit().putString(QUEUE, remaining.toString()).apply()
        } catch (_: Exception) { /* Best effort only. */ }
    }
}
