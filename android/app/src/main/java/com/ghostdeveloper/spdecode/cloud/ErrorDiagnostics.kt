package com.ghostdeveloper.spdecode.cloud

import android.content.Context
import android.os.Build
import com.ghostdeveloper.spdecode.BuildConfig
import com.ghostdeveloper.spdecode.Q3
import com.ghostdeveloper.spdecode.ReleaseIntegrity
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONArray
import org.json.JSONObject

/**
 * App -> server detailed error reporting (Pedro, 2026-12-21).
 *
 * Only failures are reported, never successes, and only sanitized enum
 * fields travel: section, catalog app slug, route kind, variant/format
 * slug and the exact error code, plus app/Android versions. File names,
 * file/text/cloud contents, credentials, identities and free text are
 * never sent. The user keeps seeing the same simple message as before;
 * the detail is internal to the server panel.
 *
 * Anti-modification gate, fail closed: a report is queued and sent only
 * while the release signer is trusted ([ReleaseIntegrity], evaluated in
 * native code) and the cloud legal consent is accepted. Sending itself
 * rides the authenticated cloud session (Play Integrity / hardware
 * attestation admission, HPKE transport), and the server additionally
 * requires that session before accepting any diagnostic. If the app was
 * modified, re-signed or instrumentation risk rejects the session, the
 * queue is dropped and no data leaves the device.
 */
internal object ErrorDiagnostics {
    // Same preferences file as CatalogDownloadDiagnostics (encoded name).
    private val PREFS get() = Q3.d(41,9,252,210,181,154,112,86,127,18,241,219,175,129,99,76,103,13,225,198,161,139,107,80,54,8,227,236)
    private const val QUEUE = "pending-error-reports"
    private const val MAX_QUEUED = 20
    // One flush at a time: a background flush after a decode and an
    // app-start flush must never send the same batch twice.
    private val flushing = AtomicBoolean(false)

    // Mirror of the server allowlists (c9-diagnostics DETAILED_*). Values
    // outside them are normalized here so a report is never rejected for
    // cardinality and never carries an arbitrary string.
    private val SECTIONS = setOf(
        "files", "text", "http-injector", "server-vpn", "catalog",
        "cloud", "support", "store", "app-analysis", "other",
    )
    private val KINDS = setOf(
        "file", "text", "cloud", "server-vpn", "catalog",
        "download", "decode", "export", "report", "other",
    )
    private val SLUG = Regex("[a-z0-9][a-z0-9._-]{0,47}")
    private val CODE = Regex("[A-Z][A-Z0-9_]{2,49}")

    fun sanitizeSection(value: String?): String =
        value?.takeIf { it in SECTIONS } ?: "other"

    fun sanitizeKind(value: String?): String =
        value?.takeIf { it in KINDS } ?: "other"

    fun sanitizeSlug(value: String?): String =
        value?.lowercase()?.takeIf { SLUG.matches(it) } ?: "unknown"

    fun sanitizeCode(value: String?): String =
        value?.uppercase()?.takeIf { CODE.matches(it) } ?: "APP_ERROR"

    /** Exact stable code for a failure; never a free-text message. */
    fun codeFor(error: Throwable, fallback: String): String = when (error) {
        is CloudDecodeClient.Failure -> sanitizeCode(error.code)
        is TimeoutCancellationException -> "OPERATION_TIMEOUT"
        is OutOfMemoryError -> "OUT_OF_MEMORY"
        is SecurityException -> "INTEGRITY_REJECTED"
        is IOException -> {
            val raw = error.message.orEmpty().uppercase()
            val embedded = Regex("[A-Z][A-Z0-9_]{2,49}").find(raw)?.value
            when {
                embedded != null && (embedded.startsWith("CLOUD_") ||
                    embedded.startsWith("CATALOG_") ||
                    embedded.startsWith("RESULT_") ||
                    embedded.endsWith("_REJECTED") ||
                    embedded.endsWith("_UNAVAILABLE") ||
                    embedded.endsWith("_INVALID") ||
                    embedded.endsWith("_ERROR") ||
                    embedded.endsWith("_TIMEOUT") ||
                    embedded.endsWith("_LIMIT")) -> sanitizeCode(embedded)
                else -> sanitizeCode(fallback)
            }
        }
        is IllegalArgumentException, is IllegalStateException ->
            "VALIDATION_ERROR"
        else -> sanitizeCode(fallback)
    }

    private fun trusted(context: Context): Boolean =
        try {
            ReleaseIntegrity.isTrusted(context) &&
                CloudLegalConsent.accepted(context)
        } catch (_: Exception) {
            false
        }

    private fun loadQueue(context: Context): JSONArray = try {
        JSONArray(
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(QUEUE, "[]"),
        )
    } catch (_: Exception) {
        JSONArray()
    }

    private fun saveQueue(context: Context, queue: JSONArray) {
        try {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(QUEUE, queue.toString()).apply()
        } catch (_: Exception) { /* Diagnostics must never break the app. */ }
    }

    /**
     * Queue one sanitized failure and try to send it. Identical queued
     * tuples are de-duplicated so a repeated failure cannot flood the
     * server throttle. Untrusted builds drop everything, including any
     * previously queued report.
     */
    /** Queue only; used when the session itself just failed. */
    fun record(
        context: Context,
        section: String,
        app: String?,
        kind: String,
        variant: String?,
        code: String,
    ) {
        try {
            if (!trusted(context)) {
                saveQueue(context, JSONArray())
                return
            }
            val report = JSONObject()
                .put("type", "error")
                .put("section", sanitizeSection(section))
                .put("app", sanitizeSlug(app))
                .put("kind", sanitizeKind(kind))
                .put("variant", sanitizeSlug(variant))
                .put("code", sanitizeCode(code))
                .put("appVersion", BuildConfig.VERSION_NAME)
                .put("versionCode", BuildConfig.VERSION_CODE)
                .put("sdk", Build.VERSION.SDK_INT)
            val queue = loadQueue(context)
            val key = listOf(
                report.getString("section"), report.getString("app"),
                report.getString("kind"), report.getString("variant"),
                report.getString("code"),
            ).joinToString("|")
            var duplicate = false
            for (i in 0 until queue.length()) {
                val item = queue.optJSONObject(i) ?: continue
                val itemKey = listOf(
                    item.optString("section"), item.optString("app"),
                    item.optString("kind"), item.optString("variant"),
                    item.optString("code"),
                ).joinToString("|")
                if (itemKey == key) { duplicate = true; break }
            }
            if (!duplicate) {
                queue.put(report)
                val trimmed = JSONArray()
                for (i in maxOf(0, queue.length() - MAX_QUEUED)
                    until queue.length()) {
                    trimmed.put(queue.getJSONObject(i))
                }
                saveQueue(context, trimmed)
            }
        } catch (_: Exception) { /* Best effort only. */ }
    }

    suspend fun recordAndFlush(
        context: Context,
        client: CloudDecodeClient,
        section: String,
        app: String?,
        kind: String,
        variant: String?,
        code: String,
    ) {
        record(context, section, app, kind, variant, code)
        flush(context, client)
    }

    /** Convenience overload deriving the exact code from [error]. */
    suspend fun recordAndFlush(
        context: Context,
        client: CloudDecodeClient,
        section: String,
        app: String?,
        kind: String,
        variant: String?,
        error: Throwable,
        fallbackCode: String,
    ) = recordAndFlush(
        context, client, section, app, kind, variant,
        codeFor(error, fallbackCode),
    )

    /**
     * Send the queued reports as ONE batched telemetry request
     * through the authenticated session, so a backlog of failures
     * never becomes a burst of requests against the user's budget.
     * Only a batch-shape rejection falls back to single reports, and
     * a rate limit stops the flush at once with the queue intact.
     * Anything the server never sees stays queued for the next
     * session; an integrity or consent rejection drops the whole
     * queue instead of retrying. Best effort only: this never throws
     * to, or blocks, the user.
     */
    suspend fun flush(context: Context, client: CloudDecodeClient) {
        if (!flushing.compareAndSet(false, true)) return
        try {
            if (!trusted(context)) {
                saveQueue(context, JSONArray())
                return
            }
            val queue = loadQueue(context)
            if (queue.length() == 0) return
            try {
                client.reportErrors(queue)
                // Drop only what was sent; a failure recorded while
                // the batch was in flight stays queued.
                val sentKeys = (0 until queue.length()).map { i ->
                    val item = queue.getJSONObject(i)
                    listOf("section", "app", "kind", "variant", "code")
                        .joinToString("|") { item.optString(it) }
                }.toSet()
                val current = loadQueue(context)
                val remaining = JSONArray()
                for (i in 0 until current.length()) {
                    val item = current.getJSONObject(i)
                    val key = listOf("section", "app", "kind", "variant", "code")
                        .joinToString("|") { item.optString(it) }
                    if (key !in sentKeys) remaining.put(item)
                }
                saveQueue(context, remaining)
                return
            } catch (error: CancellationException) {
                throw error
            } catch (failure: CloudDecodeClient.Failure) {
                when {
                    failure.code == "INTEGRITY_REJECTED" ||
                        failure.code == "LEGAL_CONSENT_REQUIRED" -> {
                        // Fail closed: never keep data a modified
                        // build could exfiltrate.
                        saveQueue(context, JSONArray())
                        return
                    }
                    failure.code == "RATE_LIMITED" ||
                        failure.httpStatus == 429 -> return
                    failure.code !in setOf("INVALID_REQUEST", "INVALID_INPUT") ->
                        return
                    // Batch shape not accepted yet: fall through to
                    // single reports below.
                }
            } catch (_: Exception) {
                return
            }
            val remaining = JSONArray()
            for (i in 0 until queue.length()) {
                val item = queue.getJSONObject(i)
                try {
                    client.reportError(item)
                } catch (error: CancellationException) {
                    // Keep this and every unsent report queued.
                    for (j in i until queue.length())
                        remaining.put(queue.getJSONObject(j))
                    saveQueue(context, remaining)
                    throw error
                } catch (failure: CloudDecodeClient.Failure) {
                    when {
                        failure.code == "INTEGRITY_REJECTED" ||
                            failure.code == "LEGAL_CONSENT_REQUIRED" -> {
                            saveQueue(context, JSONArray())
                            return
                        }
                        failure.code == "RATE_LIMITED" ||
                            failure.httpStatus == 429 -> {
                            for (j in i until queue.length())
                                remaining.put(queue.getJSONObject(j))
                            saveQueue(context, remaining)
                            return
                        }
                        // A definitively rejected single report is
                        // dropped; the rest still go out.
                        failure.code == "INVALID_REQUEST" -> Unit
                        else -> remaining.put(item)
                    }
                } catch (_: Exception) {
                    remaining.put(item)
                }
            }
            saveQueue(context, remaining)
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) { /* Best effort only. */ }
        finally {
            flushing.set(false)
        }
    }
}
