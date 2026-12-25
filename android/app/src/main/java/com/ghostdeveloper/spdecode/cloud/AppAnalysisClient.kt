package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import android.provider.OpenableColumns
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.ghostdeveloper.spdecode.NativeCommerceAuth
import com.ghostdeveloper.spdecode.CommerceSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.ZipFile
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.coroutineContext

/**
 * SP-DECODE Arnes: paid APK analysis over the V2 transport
 * (CloudDecodeClient.appAnalysisRequest, ops 25-30, HPKE-encrypted like
 * the former internal analyzer). One credit-backed job at a time.
 *
 * Transport is the same shape as the former internal analyzer: the accountToken (fresh
 * NativeCommerceAuth session token) travels inside the HPKE-encrypted
 * request body, never in WorkManager and never as a plaintext Bearer.
 * The server — never the client — decides price, balance and whether the
 * button is enabled. No consent checkbox exists in this flow, so start()
 * never sends one and the server never requires it. No deviceKeyHash is
 * sent: the server derives it from the device key itself.
 *
 * The checkpoint (job id, upload token, SAF uri) is encrypted with
 * AndroidKeyStore AES-256-GCM. The finished result.zip is saved under
 * filesDir/app-analysis/ so the user can re-export it without the server
 * link. WorkManager (AppAnalysisWorker) drives executeQueued(); the
 * Activity only observes the local snapshot. The result download uses the
 * signed link the server returns (JobView.downloadUrl).
 * only for that download and its Bearer fallback.
 */
internal class AppAnalysisClient(context: Context, private val cloud: CloudDecodeClient = CloudDecodeClient(context)) {
    internal class Failure(val code: String, val status: Int = 0) : IOException(code)

    data class Preflight(
        val creditsAvailable: Int, val balance: Int, val held: Int,
        val creditPriceCents: Int, val currency: String,
        val creditsPerAnalysis: Int = 1,
        val agentAvatar: String? = null,
    )
    /** Optional per-job catalog totals from the server (op 30 `resultSummary`).
     * Null when the server did not send them (e.g. jobs completed before the
     * server change): the UI must hide the line, never show invented zeros. */
    data class ResultSummary(val servers: Int, val networks: Int)

    data class JobView(
        val jobId: String, val status: String, val phaseCode: String?,
        val progressPercent: Int?, val receivedBytes: Long, val totalBytes: Long,
        val filename: String, val packageName: String?, val appName: String?,
        val creditState: String, val errorCode: String?, val needsToken: Boolean,
        val isNewCatalogCandidate: Boolean,
        val resultBytes: Long?, val resultSha256: String?, val downloadUrl: String?,
        val expiresAt: String?, val createdAt: String?,
        val updatedAt: String?,
        val resultSummary: ResultSummary? = null,
    ) {
        val active: Boolean get() = status !in setOf(
            "COMPLETED", "COMPLETED_PARTIAL", "FAILED", "REJECTED", "EXPIRED")
        val terminal: Boolean get() = !active
        val displayName: String get() = HarnessPresentation.name(appName, filename, packageName)
    }
    /**
     * Optional data the user may add in stage 2 of the import wizard.
     * Every field is optional: leaving one empty never blocks the analysis
     * (if the analysis later needs it, the result is partial, which the
     * analysis itself reports). Values travel only inside the existing
     * HPKE-encrypted APP_ANALYSIS_START payload and, until that request
     * succeeds, inside the AndroidKeyStore-encrypted local checkpoint.
     * They are removed from the checkpoint as soon as the job exists.
     */
    data class OptionalInputs(
        val deviceId: String? = null,
        val accessCode: String? = null,
        val token: String? = null,
        val username: String? = null,
        val password: String? = null,
        val publicKey: String? = null,
        val privateKey: String? = null,
    ) {
        internal fun toJson(): JSONObject? {
            val json = JSONObject()
            fun put(key: String, value: String?, max: Int) {
                val clean = value?.trim()?.takeIf { it.isNotEmpty() } ?: return
                if (clean.length > max)
                    throw IOException("APP_ANALYSIS_OPTIONAL_INPUT_TOO_LARGE")
                json.put(key, clean)
            }
            put("deviceId", deviceId, 8192)
            put("accessCode", accessCode, 8192)
            put("token", token, 8192)
            put("username", username, 8192)
            put("password", password, 8192)
            put("publicKey", publicKey, 16384)
            put("privateKey", privateKey, 16384)
            return json.takeIf { it.length() > 0 }
        }
    }

    /** Stage-1 inspection result: the file was accepted for the wizard. */
    data class ImportInfo(
        val filename: String, val totalBytes: Long, val packageName: String?,
    )

    data class Snapshot(
        val active: Boolean, val job: JobView?, val error: String?,
        val filename: String, val preflight: Preflight?,
        val totalBytes: Long = 0L, val chunked: Boolean = false,
    )

    companion object {
        const val MAX_BYTES = 150L * 1000L * 1000L
        // Optional sample/config file (stage 3): it rides inside the
        // encrypted START payload, so it is capped well below APK size.
        const val MAX_SAMPLE_BYTES = 2L * 1024L * 1024L
        private const val MAX_CHUNK = 2 * 1024 * 1024
        private const val MAX_RESULT_BYTES = 32 * 1024 * 1024
        private const val WORK_BUDGET_MS = 6L * 60L * 1000L
        private val KEY_ALIAS get() = Q3.d(41,9,252,210,181,154,112,86,13,16,224,223,145,140,98,74,38,16,251,206,181,186,114,18)
        private val PREFS get() = Q3.d(41,9,252,210,181,154,112,86,127,16,224,223,227,140,98,74,38,16,251,206,181)
        // Cached preflight (balance/price/creditsPerAnalysis) is only a
        // display hint; the server re-decides at start. The cache is real
        // (preflight() serves it) but short, so credits availability is
        // never an old copy.
        private const val PREFLIGHT_CACHE_TTL_MS = CatalogSyncPolicy.PREFLIGHT_CACHE_TTL_MS
        // Preflight/history dedupe, shared across client instances (the
        // Activity observer, the analysis screen and the history screen each
        // hold their own AppAnalysisClient): concurrent callers share one
        // request (single-flight mutex) and repeat calls inside a short
        // window reuse the result instead of re-hitting the server.
        private const val DEDUPE_TTL_MS = 20_000L
        private val preflightMutex = Mutex()
        private val historyMutex = Mutex()
        @Volatile private var preflightCache: Pair<String, Preflight>? = null
        @Volatile private var preflightCacheAt: Long = 0L
        @Volatile private var historyCache: Pair<String, List<JobView>>? = null
        @Volatile private var historyCacheAt: Long = 0L
        // Status long-poll capability: false once an old server rejects the
        // waitMs fields, so later polls use spaced polling without probing.
        @Volatile private var statusLongPollSupported: Boolean? = null
        internal fun invalidatePreflightCache() {
            preflightCache = null; preflightCacheAt = 0L
        }
    }

    private val app = context.applicationContext
    private val resolver = app.contentResolver
    private val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val resultsDir = File(app.filesDir, "app-analysis")
        .also { if (!it.isDirectory && !it.mkdirs()) throw IOException("APP_ANALYSIS_STORAGE_UNAVAILABLE") }

    // -- Encrypted local state (same AES/GCM pattern as NativeCommerceAuth). --
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).build())
        return generator.generateKey()
    }
    private fun encrypt(value: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        return Base64.encodeToString(cipher.iv + cipher.doFinal(value.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
    }
    private fun decrypt(value: String): String {
        val bytes = Base64.decode(value, Base64.NO_WRAP)
        if (bytes.size < 29) throw IOException("APP_ANALYSIS_LOCAL_STATE_INVALID")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes.copyOfRange(0, 12)))
        return String(cipher.doFinal(bytes.copyOfRange(12, bytes.size)), Charsets.UTF_8)
    }
    private fun readState(): JSONObject? {
        val raw = prefs.getString("checkpoint", null) ?: return null
        return runCatching { JSONObject(decrypt(raw)) }.getOrNull()
    }
    private fun writeState(state: JSONObject) {
        if (!prefs.edit().putString("checkpoint", encrypt(state.toString())).commit())
            throw IOException("APP_ANALYSIS_LOCAL_STATE_UNAVAILABLE")
    }
    private fun clearState() {
        prefs.edit().remove("checkpoint").apply()
    }

    private fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun token(): String =
        NativeCommerceAuth(app).sessionToken() ?: throw Failure("SIGN_IN_REQUIRED", 401)

    private fun owner(): String? {
        val auth = NativeCommerceAuth(app)
        if (auth.sessionToken() == null) return null
        auth.restoreCachedIdentity()
        return HarnessPresentation.text(CommerceSession.user?.id)
    }
    private fun JSONObject.text(key: String): String? =
        if (isNull(key)) null else HarnessPresentation.text(optString(key))

    // Mirror of the internal analyzer post: a fresh accountToken on every
    // attempt, bound into a copy of the payload, inside the V2
    // HPKE-encrypted request. CloudDecodeClient.Failure is converted to
    // this client's Failure preserving code and status: the UI and the
    // worker match on those codes (e.g. INSUFFICIENT_CREDITS).
    private suspend fun analysisPost(op: Int, payload: JSONObject, bytes: ByteArray? = null): JSONObject {
        var attempts = 0
        while (true) {
            coroutineContext.ensureActive()
            val accountToken = NativeCommerceAuth(app).sessionToken()
                ?: throw Failure("SIGN_IN_REQUIRED", 401)
            // The bearer travels ONLY within the V2 HPKE-encrypted request.
            // It is never saved in WorkManager or sent anywhere else.
            val bound = JSONObject(payload.toString()).put("accountToken", accountToken)
            try {
                return cloud.appAnalysisRequest(op, bound, bytes)
            } catch (error: CloudDecodeClient.Failure) {
                if (error.code !in setOf("RATE_LIMITED", "SERVICE_UNAVAILABLE",
                        "APP_ANALYSIS_UNAVAILABLE") || attempts >= 5)
                    throw Failure(error.code, error.httpStatus)
                attempts++
                delay(maxOf(error.retryAfterMillis, 15_000L).coerceAtMost(60_000L))
            }
        }
    }

    fun jobViewOf(raw: JSONObject): JobView = JobView(
        jobId = raw.optString("jobId"),
        status = raw.optString("status"),
        phaseCode = raw.text("phaseCode"),
        progressPercent = if (raw.has("progressPercent") && !raw.isNull("progressPercent"))
            raw.optInt("progressPercent") else null,
        receivedBytes = raw.optLong("receivedBytes"),
        totalBytes = raw.optLong("totalBytes"),
        filename = raw.text("filename").orEmpty(),
        packageName = raw.text("packageName"),
        appName = raw.text("appName"),
        creditState = raw.optString("creditState"),
        errorCode = raw.text("errorCode"),
        needsToken = raw.optBoolean("needsToken", false),
        isNewCatalogCandidate = raw.optBoolean("isNewCatalogCandidate", false),
        resultBytes = if (raw.has("resultBytes") && !raw.isNull("resultBytes"))
            raw.optLong("resultBytes") else null,
        resultSha256 = raw.text("resultSha256"),
        downloadUrl = raw.text("downloadUrl"),
        expiresAt = raw.text("expiresAt"),
        createdAt = raw.text("createdAt"),
        updatedAt = raw.text("updatedAt"),
        resultSummary = raw.optJSONObject("resultSummary")?.let { summary ->
            if (summary.has("servers") && !summary.isNull("servers") &&
                summary.has("networks") && !summary.isNull("networks"))
                ResultSummary(summary.optInt("servers"), summary.optInt("networks"))
            else null
        },
    )

    private fun cachedPreflight(account: String): Preflight? {
        val stored = prefs.getString("preflight", null)?.let {
            runCatching { JSONObject(decrypt(it)) }.getOrNull()
        }?.takeIf { it.text("owner") == account &&
            CatalogSyncPolicy.preflightCacheFresh(
                it.optLong("cachedAt", 0L), System.currentTimeMillis()) }
        return stored?.let {
            Preflight(it.optInt("creditsAvailable"), it.optInt("balance"),
                it.optInt("held"), it.optInt("creditPriceCents"),
                it.optString("currency").takeIf { s -> s.isNotBlank() } ?: "USD",
                it.optInt("creditsPerAnalysis", 1), it.text("agentAvatar"))
        }
    }

    /**
     * Server-authoritative preflight: credits + price. Single-flight across
     * callers/instances; served from the in-memory dedupe window, then the
     * encrypted cache inside its short TTL (resume/tab-entry no longer
     * refetch every time); [force] is the explicit user refresh. The server
     * re-decides at start, so a seconds-old hint can never spend wrongly.
     */
    suspend fun preflight(force: Boolean = false): Preflight =
        withContext(Dispatchers.IO) { preflightMutex.withLock {
            val account = owner() ?: throw Failure("SIGN_IN_REQUIRED", 401)
            if (!force) {
                preflightCache?.takeIf { it.first == account &&
                    System.currentTimeMillis() - preflightCacheAt in 0..DEDUPE_TTL_MS
                }?.let { return@withLock it.second }
                cachedPreflight(account)?.let { return@withLock it }
            }
            val fresh = fetchPreflight(account)
            preflightCache = account to fresh
            preflightCacheAt = System.currentTimeMillis()
            fresh
        } }

    private suspend fun fetchPreflight(account: String): Preflight = withContext(Dispatchers.IO) {
        val raw = analysisPost(CloudOperation.APP_ANALYSIS_PREFLIGHT, JSONObject())
        if (owner() != account) throw Failure("SIGN_IN_REQUIRED", 401)
        val preflight = Preflight(
            creditsAvailable = raw.optInt("creditsAvailable"),
            balance = raw.optInt("balance"),
            held = raw.optInt("held"),
            creditPriceCents = raw.optInt("creditPriceCents"),
            currency = raw.optString("currency").takeIf { it.isNotBlank() } ?: "USD",
            creditsPerAnalysis = raw.optInt("creditsPerAnalysis", 1),
            agentAvatar = raw.optJSONObject("agent")?.text("avatar"),
        )
        // Independent cache: refreshing balance must not overwrite a worker checkpoint.
        val cache = JSONObject().put("owner", account)
            .put("creditsAvailable", preflight.creditsAvailable)
            .put("balance", preflight.balance).put("held", preflight.held)
            .put("creditPriceCents", preflight.creditPriceCents)
            .put("currency", preflight.currency)
            .put("creditsPerAnalysis", preflight.creditsPerAnalysis)
            .put("agentAvatar", preflight.agentAvatar)
            .put("cachedAt", System.currentTimeMillis())
        prefs.edit().putString("preflight", encrypt(cache.toString())).commit()
        preflight
    }

    fun hasActiveJob(): Boolean {
        val state = readState() ?: return false
        if (state.text("owner") != null && state.text("owner") != owner()) return false
        val job = state.optJSONObject("job")
        return job?.let { jobViewOf(it).active } ?: (state.text("uri") != null && !state.optBoolean("terminal"))
    }

    /** Local snapshot for the observer: no network, never a progress estimate. */
    fun snapshot(): Snapshot? {
        val state = readState() ?: JSONObject()
        val account = owner() ?: return null
        if (state.text("owner") != null && state.text("owner") != account) return null
        val job = state.optJSONObject("job")?.let { runCatching { jobViewOf(it) }.getOrNull() }
        val preflight = cachedPreflight(account)
        return Snapshot(
            active = job?.active ?: (state.text("uri") != null && !state.optBoolean("terminal")), job = job,
            error = state.text("error"),
            filename = state.optString("filename"),
            preflight = preflight, totalBytes = state.optLong("totalBytes"),
            chunked = state.optBoolean("chunked", selectedChunked()),
        )
    }

    private fun filename(uri: Uri): String {
        var raw = ""
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val column = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (column >= 0) raw = c.getString(column).orEmpty()
            }
        }
        val extension = raw.substringAfterLast('.', missingDelimiterValue = "").lowercase()
        if (extension !in setOf("apk", "apks")) throw IOException("APP_ANALYSIS_FORMAT_UNSUPPORTED")
        val base = raw.substringBeforeLast('.')
            .replace(Regex("[^A-Za-z0-9_. -]"), "_")
            .trim('.', ' ').take(88)
        return (base.ifEmpty { "spdecode-sample" }) + "." + extension
    }

    private fun selectedChunked(): Boolean = app.getSharedPreferences(
        HarnessPresentation.TRANSFER_PREFS, Context.MODE_PRIVATE)
        .getBoolean(HarnessPresentation.TRANSFER_KEY, false)

    private fun size(uri: Uri): Long = runCatching {
        resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getLong(0).coerceAtLeast(0L) else 0L
        } ?: 0L
    }.getOrDefault(0L)

    private fun displayName(uri: Uri): String {
        var raw = ""
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val column = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (column >= 0) raw = c.getString(column).orEmpty()
            }
        }
        return raw.replace(Regex("[^A-Za-z0-9_. -]"), "_").trim('.', ' ')
            .take(96).ifEmpty { "sample" }
    }

    /**
     * Stage 1 gate, run as soon as the user imports the APK/APKS and
     * before stages 2-3 are shown: format, size and the prohibited-app
     * rejection all happen here, in the app, with no credit reserved and
     * nothing uploaded. The package name is read from the archive's own
     * manifest (base.apk inside an .apks); APK code is never executed.
     */
    suspend fun inspectImport(uri: Uri): ImportInfo = withContext(Dispatchers.IO) {
        val name = filename(uri) // throws APP_ANALYSIS_FORMAT_UNSUPPORTED
        val total = size(uri)
        if (total > MAX_BYTES) throw IOException("APP_ANALYSIS_INPUT_TOO_LARGE")
        val archive = File.createTempFile("harness-inspect-", ".bin", app.cacheDir)
        try {
            val (copied, _) = hashFile(uri, archive) // enforces MAX_BYTES too
            val packageName = archivePackageName(archive, name)
                ?: throw IOException("APP_ANALYSIS_INVALID_APK")
            if (AppAnalysisImportPolicy.isProhibitedPackage(packageName))
                throw IOException("APP_ANALYSIS_PROHIBITED_APP")
            ImportInfo(name, copied, packageName)
        } finally { archive.delete() }
    }

    @Suppress("DEPRECATION")
    private fun archivePackageName(archive: File, filename: String): String? = runCatching {
        var base: File? = null
        try {
            val apk = if (filename.endsWith(".apks", ignoreCase = true)) {
                base = File.createTempFile("harness-base-", ".apk", app.cacheDir)
                ZipFile(archive).use { zip ->
                    val entries = zip.entries().asSequence()
                        .filter { !it.isDirectory && it.name.endsWith(".apk") }.toList()
                    val entry = entries.firstOrNull {
                        it.name.substringAfterLast('/') in setOf("base.apk", "base-master.apk")
                    } ?: entries.singleOrNull() ?: return@runCatching null
                    var bytes = 0L
                    zip.getInputStream(entry).use { input ->
                        base!!.outputStream().use { output ->
                            val buffer = ByteArray(256 * 1024)
                            while (true) {
                                val n = input.read(buffer); if (n < 0) break
                                bytes += n
                                if (bytes > MAX_BYTES) return@runCatching null
                                output.write(buffer, 0, n)
                            }
                        }
                    }
                }
                base!!
            } else archive
            app.packageManager.getPackageArchiveInfo(apk.absolutePath, 0)?.packageName
        } finally { base?.delete() }
    }.getOrNull()

    /**
     * Called only from stage 3 ("Listo, analizar"), after stage 1 accepted
     * the file. Optional inputs/sample are stored only in the encrypted
     * checkpoint until APP_ANALYSIS_START succeeds.
     */
    fun queue(
        uri: Uri,
        inputs: OptionalInputs = OptionalInputs(),
        sampleUri: Uri? = null,
    ) {
        if (hasActiveJob()) throw IOException("APP_ANALYSIS_ALREADY_ACTIVE")
        val inputsJson = inputs.toJson() // validates lengths before any state
        if (sampleUri != null && size(sampleUri) > MAX_SAMPLE_BYTES)
            throw IOException("APP_ANALYSIS_SAMPLE_TOO_LARGE")
        invalidatePreflightCache()
        try {
            resolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            if (sampleUri != null) resolver.takePersistableUriPermission(
                sampleUri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } catch (_: SecurityException) {
            throw IOException("APP_ANALYSIS_PERSISTENT_FILE_PERMISSION_REQUIRED")
        }
        val startId = ByteArray(32).also { SecureRandom().nextBytes(it) }.let { hex(it) }
        val state = JSONObject().put("uri", uri.toString()).put("filename", filename(uri))
            .put("startId", startId).put("job", JSONObject.NULL)
            .put("owner", owner() ?: throw Failure("SIGN_IN_REQUIRED", 401))
            .put("totalBytes", size(uri)).put("chunked", selectedChunked())
        if (inputsJson != null) state.put("optionalInputs", inputsJson)
        if (sampleUri != null) state.put("sampleUri", sampleUri.toString())
            .put("sampleFilename", displayName(sampleUri))
        writeState(state)
    }

    /** Stage-3 sample bytes for the encrypted START payload, capped. */
    private fun sampleFileJson(state: JSONObject): JSONObject? {
        val rawUri = state.text("sampleUri") ?: return null
        val bytes = (resolver.openInputStream(Uri.parse(rawUri))
            ?: throw IOException("APP_ANALYSIS_SAMPLE_UNAVAILABLE")).use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer); if (n < 0) break
                if (out.size() + n > MAX_SAMPLE_BYTES)
                    throw IOException("APP_ANALYSIS_SAMPLE_TOO_LARGE")
                out.write(buffer, 0, n)
            }
            out.toByteArray()
        }
        if (bytes.isEmpty()) throw IOException("APP_ANALYSIS_SAMPLE_UNAVAILABLE")
        return JSONObject()
            .put("filename", state.optString("sampleFilename").ifBlank { "sample" })
            .put("totalBytes", bytes.size)
            .put("sha256", hex(MessageDigest.getInstance("SHA-256").digest(bytes)))
            .put("contentBase64", Base64.encodeToString(bytes, Base64.NO_WRAP))
    }

    private suspend fun hashFile(uri: Uri, archive: File? = null): Pair<Long, String> = withContext(Dispatchers.IO) {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(256 * 1024)
        var total = 0L
        val copy = archive?.outputStream()
        try {
            (resolver.openInputStream(uri) ?: throw IOException("APP_ANALYSIS_FILE_UNAVAILABLE")).use { src ->
                while (true) {
                    coroutineContext.ensureActive()
                    val count = src.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    total += count
                    if (total > MAX_BYTES) throw IOException("APP_ANALYSIS_INPUT_TOO_LARGE")
                    digest.update(buffer, 0, count)
                    copy?.write(buffer, 0, count)
                }
            }
            if (total == 0L) throw IOException("APP_ANALYSIS_EMPTY_FILE")
            total to hex(digest.digest())
        } finally {
            copy?.close()
            buffer.fill(0)
        }
    }

    /** Read Android's declared label only; never load or execute APK code. */
    @Suppress("DEPRECATION")
    private fun applicationLabel(archive: File, filename: String): String? = runCatching {
        var base: File? = null
        try {
            val apk = if (filename.endsWith(".apks", ignoreCase = true)) {
                base = File.createTempFile("harness-base-", ".apk", app.cacheDir)
                ZipFile(archive).use { zip ->
                    val entries = zip.entries().asSequence().filter { !it.isDirectory && it.name.endsWith(".apk") }.toList()
                    val entry = entries.firstOrNull { it.name.substringAfterLast('/') in setOf("base.apk", "base-master.apk") }
                        ?: entries.singleOrNull() ?: return@runCatching null
                    var bytes = 0L
                    zip.getInputStream(entry).use { input -> base!!.outputStream().use { output ->
                        val buffer = ByteArray(256 * 1024)
                        while (true) {
                            val n = input.read(buffer); if (n < 0) break
                            bytes += n
                            if (bytes > MAX_BYTES) return@runCatching null
                            output.write(buffer, 0, n)
                        }
                    } }
                }
                base!!
            } else archive
            val pm = app.packageManager
            val info = pm.getPackageArchiveInfo(apk.absolutePath, 0)?.applicationInfo ?: return@runCatching null
            info.sourceDir = apk.absolutePath
            info.publicSourceDir = apk.absolutePath
            HarnessPresentation.text(info.loadLabel(pm).toString())?.takeUnless { it == info.packageName }
        } finally { base?.delete() }
    }.getOrNull()

    private fun saveJob(state: JSONObject, job: JobView, error: String = ""): JSONObject {
        val raw = JSONObject()
            .put("jobId", job.jobId).put("status", job.status)
            .put("phaseCode", job.phaseCode)
            .put("receivedBytes", job.receivedBytes).put("totalBytes", job.totalBytes)
            .put("filename", job.filename).put("packageName", job.packageName)
            .put("appName", job.appName ?: state.text("appName")).put("creditState", job.creditState)
            .put("errorCode", job.errorCode).put("needsToken", job.needsToken)
            .put("resultSha256", job.resultSha256).put("downloadUrl", job.downloadUrl)
            .put("expiresAt", job.expiresAt).put("createdAt", job.createdAt)
            .put("updatedAt", job.updatedAt).put("isNewCatalogCandidate", job.isNewCatalogCandidate)
        if (job.progressPercent != null) raw.put("progressPercent", job.progressPercent)
        if (job.resultBytes != null) raw.put("resultBytes", job.resultBytes)
        if (job.resultSummary != null) raw.put("resultSummary", JSONObject()
            .put("servers", job.resultSummary.servers)
            .put("networks", job.resultSummary.networks))
        return state.put("job", raw).put("error", error)
    }

    private suspend fun sendRemaining(state: JSONObject): JSONObject {
        var current = state
        val job = jobViewOf(current.getJSONObject("job"))
        val uri = Uri.parse(current.optString("uri"))
        val (total, digest) = hashFile(uri)
        if (total != job.totalBytes) throw IOException("APP_ANALYSIS_FILE_CHANGED")
        val chunkBytes = current.optInt("chunkBytes", MAX_CHUNK)
        var sent = job.receivedBytes
        var next = (sent / chunkBytes).toInt()
        val block = ByteArray(chunkBytes)
        val discard = ByteArray(256 * 1024)
        try {
            (resolver.openInputStream(uri) ?: throw IOException("APP_ANALYSIS_FILE_UNAVAILABLE")).use { src ->
                var remaining = sent
                while (remaining > 0L) {
                    coroutineContext.ensureActive()
                    val count = src.read(discard, 0, minOf(remaining, discard.size.toLong()).toInt())
                    if (count < 0) throw IOException("APP_ANALYSIS_FILE_CHANGED")
                    if (count == 0) continue
                    remaining -= count
                }
                while (sent < total) {
                    coroutineContext.ensureActive()
                    var count = 0
                    val expectedSize = minOf(chunkBytes.toLong(), total - sent).toInt()
                    while (count < expectedSize) {
                        coroutineContext.ensureActive()
                        val n = src.read(block, count, expectedSize - count)
                        if (n < 0) throw IOException("APP_ANALYSIS_FILE_CHANGED")
                        if (n == 0) continue
                        count += n
                    }
                    val piece = block.copyOf(count)
                    try {
                        // The chunk bytes travel as the V2 binary tail (like
                        // the former internal analyzer op 22): the server synthesizes dataBase64
                        // from them. A 2 MB chunk as Base64 inside the JSON
                        // metadata would exceed the native 1 MB metadata cap.
                        val payload = JSONObject()
                            .put("jobId", job.jobId)
                            .put("uploadToken", current.optString("uploadToken"))
                            .put("index", next)
                            .put("chunkSha256", hex(MessageDigest.getInstance("SHA-256").digest(piece)))
                        val ack = analysisPost(CloudOperation.APP_ANALYSIS_CHUNK, payload, piece)
                        if (ack.optLong("receivedBytes", -1L) != sent + count ||
                            ack.optInt("nextChunk", -1) != next + 1)
                            throw IOException("APP_ANALYSIS_CHUNK_ACK_INVALID")
                        sent += count
                        next++
                        current = saveJob(current, job.copy(receivedBytes = sent))
                        writeState(current)
                        // No artificial pause between chunks (the former
                        // 4.5 s chunked delay): the next frame goes out as
                        // soon as the server acked this one.
                    } finally {
                        piece.fill(0)
                    }
                }
            }
        } finally {
            block.fill(0); discard.fill(0)
        }
        return current
    }

    /** Downloads result.zip for a completed job and saves it locally so the
     * user can re-export it without the server link. Best-effort: a failed
     * save never fails the (already terminal) job. Returns true when the
     * local copy is present and its SHA-256 matches. */
    private suspend fun saveLocalResult(job: JobView): Boolean = withContext(Dispatchers.IO) {
        if (job.resultSha256.isNullOrBlank() || job.status !in setOf("COMPLETED", "COMPLETED_PARTIAL"))
            return@withContext false
        val file = File(resultsDir, job.jobId + ".zip")
        if (file.exists() && file.length() <= MAX_RESULT_BYTES &&
            runCatching { file.inputStream().use { src ->
                val digest = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(256 * 1024)
                while (true) { val n = src.read(buffer); if (n < 0) break; digest.update(buffer, 0, n) }
                hex(digest.digest()) == job.resultSha256
            } }.getOrDefault(false)) {
            indexResult(job)
            return@withContext true
        }
        try {
            // Signed download link from the JobView: direct HTTPS, no
            // Authorization header (the HMAC exp/sig in the URL is the
            // credential). Fallback, only when the server sent no link, is
            // the Bearer download on the V2 route. Only https links are
            // followed; anything else falls back.
            val signed = job.downloadUrl?.takeIf {
                it.isNotBlank() && (it.startsWith("https://") || it.startsWith("/"))
            }
            val url = when {
                signed == null -> URL(com.ghostdeveloper.spdecode.NativeProfileRules.r(20,0,job.jobId)[0])
                signed.startsWith("/") -> URL(com.ghostdeveloper.spdecode.NativeProfileRules.r(22,0,signed)[0])
                else -> URL(signed)
            }
            val connection = url.openConnection() as HttpURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 8000
                connection.readTimeout = 60000
                connection.setRequestProperty("Accept", "application/zip")
                if (signed == null) {
                    val q=com.ghostdeveloper.spdecode.NativeProfileRules.r(20,0,job.jobId)
                    connection.setRequestProperty(q[6], q[7] + token())
                }
                if (connection.responseCode !in 200..299) return@withContext false
                val digest = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(256 * 1024)
                var total = 0L
                val tmp = File(resultsDir, job.jobId + ".zip.tmp")
                tmp.outputStream().use { out ->
                    connection.inputStream.use { src ->
                        while (true) {
                            coroutineContext.ensureActive()
                            val count = src.read(buffer)
                            if (count < 0) break
                            if (count == 0) continue
                            total += count
                            if (total > MAX_RESULT_BYTES) throw IOException("APP_ANALYSIS_RESULT_TOO_LARGE")
                            digest.update(buffer, 0, count)
                            out.write(buffer, 0, count)
                        }
                    }
                }
                if (hex(digest.digest()) != job.resultSha256) {
                    tmp.delete()
                    return@withContext false
                }
                if (!tmp.renameTo(file)) {
                    tmp.delete()
                    return@withContext false
                }
                indexResult(job)
                true
            } finally {
                connection.disconnect()
            }
        } catch (_: Exception) {
            false
        }
    }

    data class LocalResult(
        val jobId: String, val filename: String, val sha256: String,
        val packageName: String?, val appName: String?, val savedAt: Long,
        val owner: String? = null,
    )
    private fun indexResult(job: JobView) {
        val index = readLocalIndex().filter { it.jobId != job.jobId } +
            LocalResult(job.jobId, job.filename, job.resultSha256!!,
                job.packageName, job.appName, System.currentTimeMillis(), owner())
        writeLocalIndex(index)
        cacheJobs(listOf(job) + cachedHistory().filter { it.jobId != job.jobId })
    }
    private fun readLocalIndex(): List<LocalResult> {
        val raw = prefs.getString("localResults", null) ?: return emptyList()
        return runCatching {
            val plain = decrypt(raw)
            val array = JSONArray(plain)
            (0 until array.length()).mapNotNull { n ->
                val item = array.optJSONObject(n) ?: return@mapNotNull null
                LocalResult(item.optString("jobId"), item.optString("filename"),
                    item.optString("sha256"),
                    item.text("packageName"), item.text("appName"),
                    item.optLong("savedAt"), item.text("owner"))
            }
        }.getOrDefault(emptyList())
    }
    private fun writeLocalIndex(items: List<LocalResult>) {
        val array = JSONArray()
        items.sortedByDescending { it.savedAt }.take(50).forEach {
            array.put(JSONObject().put("jobId", it.jobId).put("filename", it.filename)
                .put("sha256", it.sha256).put("packageName", it.packageName)
                .put("appName", it.appName).put("savedAt", it.savedAt).put("owner", it.owner))
        }
        prefs.edit().putString("localResults", encrypt(array.toString())).apply()
    }
    fun localResults(): List<LocalResult> {
        val account = owner() ?: return emptyList()
        val knownJobs = cachedHistory().map { it.jobId }.toSet()
        return readLocalIndex().filter { it.owner == account || (it.owner == null && it.jobId in knownJobs) }
    }
    fun hasLocalResult(jobId: String): Boolean = localResults().any {
        it.jobId == jobId && File(resultsDir, jobId + ".zip").isFile
    }

    /** Re-export a saved result.zip to a SAF document, verifying SHA-256. */
    suspend fun exportResult(jobId: String, uri: Uri): Boolean = withContext(Dispatchers.IO) {
        val local = localResults().find { it.jobId == jobId }
            ?: return@withContext false
        val file = File(resultsDir, jobId + ".zip")
        if (!file.exists()) return@withContext false
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(256 * 1024)
        resolver.openOutputStream(uri, "w")?.use { out ->
            file.inputStream().use { src ->
                while (true) {
                    coroutineContext.ensureActive()
                    val count = src.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    digest.update(buffer, 0, count)
                    out.write(buffer, 0, count)
                }
            }
        } ?: return@withContext false
        hex(digest.digest()) == local.sha256
    }

    /**
     * Download result.zip from the server (signed link from the JobView, or
     * the Bearer fallback when the server sent no link) to a SAF document,
     * verifying SHA-256. The file is also kept locally so the next export
     * does not need the server.
     */
    suspend fun downloadResult(job: JobView, uri: Uri): Boolean = withContext(Dispatchers.IO) {
        if (job.resultSha256.isNullOrBlank()) return@withContext false
        if (saveLocalResult(job)) return@withContext exportResult(job.jobId, uri)
        false
    }

    /** Server history ("Aplicaciones"): the account's own jobs. */
    private fun cacheJobs(jobs: List<JobView>) {
        val account = owner() ?: return
        val distinct = jobs.distinctBy { it.jobId }.take(50)
        val array = JSONArray()
        distinct.forEach { job ->
            array.put(saveJob(JSONObject(), job).getJSONObject("job"))
        }
        prefs.edit().putString("history", encrypt(JSONObject()
            .put("owner", account).put("jobs", array).toString())).apply()
        historyCache = account to distinct
        historyCacheAt = System.currentTimeMillis()
    }
    fun cachedHistory(): List<JobView> {
        val account = owner() ?: return emptyList()
        return runCatching {
            val raw = JSONObject(decrypt(prefs.getString("history", null) ?: return emptyList()))
            if (raw.text("owner") != account) return emptyList()
            val array = raw.optJSONArray("jobs") ?: return emptyList()
            (0 until array.length()).mapNotNull { array.optJSONObject(it)?.let(::jobViewOf) }
        }.getOrDefault(emptyList())
    }
    /** Deduped across callers/instances like preflight: the observer, the
     * analysis screen and the history screen share one history request and
     * reuse it briefly; manual refresh passes forceRefresh=true. */
    suspend fun refreshHistory(forceRefresh: Boolean = false): List<JobView> =
        withContext(Dispatchers.IO) { historyMutex.withLock {
            val account = owner() ?: throw Failure("SIGN_IN_REQUIRED", 401)
            if (!forceRefresh) {
                historyCache?.takeIf { it.first == account &&
                    System.currentTimeMillis() - historyCacheAt in 0..DEDUPE_TTL_MS
                }?.let { return@withLock it.second }
            }
            val fresh = fetchHistory(account)
            historyCache = account to fresh
            historyCacheAt = System.currentTimeMillis()
            fresh
        } }

    private suspend fun fetchHistory(account: String): List<JobView> = withContext(Dispatchers.IO) {
        val raw = analysisPost(CloudOperation.APP_ANALYSIS_HISTORY, JSONObject())
        if (owner() != account) throw Failure("SIGN_IN_REQUIRED", 401)
        val array = raw.optJSONArray("jobs") ?: JSONArray()
        val known = cachedHistory().associateBy { it.jobId }
        val remote = (0 until array.length()).mapNotNull { n ->
            array.optJSONObject(n)?.let { runCatching { jobViewOf(it) }.getOrNull() }?.let {
                it.copy(appName = it.appName ?: known[it.jobId]?.appName)
            }
        }
        // Keep completed local exports discoverable even after server retention.
        val localIds = localResults().map { it.jobId }.toSet()
        val jobs = remote + cachedHistory().filter { old ->
            old.jobId in localIds && remote.none { it.jobId == old.jobId }
        }
        cacheJobs(jobs)
        jobs
    }

    fun noteRecoverableError(code: String) {
        val state = readState() ?: return
        val safe = code.takeIf { it.matches(Regex("[A-Z_]{3,60}")) } ?: "APP_ANALYSIS_RECONNECTING"
        writeState(state.put("error", safe))
    }
    fun noteTerminalError(code: String) {
        val state = readState() ?: return
        val safe = code.takeIf { it.matches(Regex("[A-Z_]{3,60}")) } ?: "APP_ANALYSIS_FAILED"
        val job = state.optJSONObject("job")?.let { runCatching { jobViewOf(it) }.getOrNull() }
        if (job != null) writeState(saveJob(state, job.copy(status = "FAILED", errorCode = safe), safe))
        else writeState(state.put("error", safe).put("terminal", true))
    }

    private fun statusPollDelayMs(status: String): Long = when (status) {
        "QUEUED_FOR_ANALYSIS", "AWAITING_HUMAN" -> 45_000L
        "ANALYZING" -> 25_000L
        else -> 20_000L // UPLOADED / validating
    }

    /**
     * Job status with long-poll while waiting on the server:
     * {jobId,waitMs,sinceStatus,sinceUpdatedAt} is held by the server until
     * the job changes or waitMs elapses, answering the JobView (optionally
     * with unchanged=true). Never long-polls while UPLOADING (we are the
     * uploader). An old server that rejects/ignores the extra fields falls
     * back to spaced polling (statusPollDelayMs) in the caller.
     * Returns the view plus how long the request actually took.
     */
    private suspend fun statusJob(job: JobView): Pair<JobView, Long> {
        val waiting = job.status in setOf(
            "UPLOADED", "QUEUED_FOR_ANALYSIS", "ANALYZING", "AWAITING_HUMAN")
        val startedAt = SystemClock.elapsedRealtime()
        if (!waiting || statusLongPollSupported == false) {
            val view = jobViewOf(analysisPost(CloudOperation.APP_ANALYSIS_STATUS,
                JSONObject().put("jobId", job.jobId)))
            return view to (SystemClock.elapsedRealtime() - startedAt)
        }
        val payload = JSONObject().put("jobId", job.jobId)
            .put("waitMs", 25_000).put("sinceStatus", job.status)
        job.updatedAt?.let { payload.put("sinceUpdatedAt", it) }
        job.progressPercent?.let { payload.put("sinceProgressPercent", it) }
        val raw = try {
            analysisPost(CloudOperation.APP_ANALYSIS_STATUS, payload)
        } catch (error: Failure) {
            if (error.code !in setOf("BAD_REQUEST", "INVALID_REQUEST",
                    "VALIDATION_ERROR", "APP_ANALYSIS_BAD_REQUEST",
                    "MOBILE_AUTH_BAD_REQUEST")) throw error
            // Old server validates strictly: remember and go spaced/plain.
            statusLongPollSupported = false
            val view = jobViewOf(analysisPost(CloudOperation.APP_ANALYSIS_STATUS,
                JSONObject().put("jobId", job.jobId)))
            return view to (SystemClock.elapsedRealtime() - startedAt)
        }
        if (raw.has("unchanged") || raw.optBoolean("longPoll", false))
            statusLongPollSupported = true
        return jobViewOf(raw) to (SystemClock.elapsedRealtime() - startedAt)
    }

    /** Single durable unit: start (reserves the credit) -> upload -> finish
     * (VPN gate + queue) -> poll until terminal -> save the result locally.
     * Reentrant: every retry re-verifies server-authoritative progress. */
    suspend fun executeQueued(): Unit = withContext(Dispatchers.IO) {
        var state = readState() ?: return@withContext
        if (state.text("owner") != null && state.text("owner") != owner())
            throw Failure("SIGN_IN_REQUIRED", 401)
        if (state.optBoolean("terminal")) return@withContext
        if (state.optJSONObject("job")?.let { runCatching { jobViewOf(it) }.getOrNull()?.terminal } == true)
            return@withContext
        val deadline = SystemClock.elapsedRealtime() + WORK_BUDGET_MS
        val uri = Uri.parse(state.optString("uri"))
        if (state.optString("sha256").isBlank()) {
            val archive = File.createTempFile("harness-label-", ".bin", app.cacheDir)
            try {
                val (total, digest) = hashFile(uri, archive)
                state = state.put("sha256", digest).put("totalBytes", total)
                    .put("appName", applicationLabel(archive, state.optString("filename")))
                writeState(state)
            } finally { archive.delete() }
        }
        if (state.optString("jobId").isBlank()) {
            val startPayload = JSONObject()
                .put("filename", state.optString("filename"))
                .put("totalBytes", state.optLong("totalBytes"))
                .put("sha256", state.optString("sha256"))
            // Stage-2 optional data and the stage-3 sample file travel
            // only inside this HPKE-encrypted request, like the account
            // token analysisPost binds in. Absent when the user skipped.
            state.optJSONObject("optionalInputs")?.let {
                startPayload.put("optionalInputs", it)
            }
            sampleFileJson(state)?.let { startPayload.put("sampleFile", it) }
            val started = analysisPost(CloudOperation.APP_ANALYSIS_START, startPayload)
            val id = started.optString("jobId")
            val uploadToken = started.optString("uploadToken")
            val step = started.optInt("chunkBytes")
            if (!Regex("[0-9a-f-]{36}").matches(id) ||
                !Regex("[A-Za-z0-9_-]{43}").matches(uploadToken) ||
                step !in 1..MAX_CHUNK) throw IOException("APP_ANALYSIS_INVALID_SESSION")
            state = state.put("jobId", id).put("uploadToken", uploadToken)
                .put("chunkBytes", step)
            // The optional data/sample reached the server with START; do
            // not keep copies in the local checkpoint any longer.
            state.remove("optionalInputs")
            state.remove("sampleUri")
            state.remove("sampleFilename")
            val job = JobView(id, started.optString("status", "UPLOADING"), null, null,
                0L, state.optLong("totalBytes"), state.optString("filename"), null, state.text("appName"),
                "held", null, false, false, null, null, null, null, null, null)
            state = saveJob(state, job)
            writeState(state)
            invalidatePreflightCache() // credit is now held
        }
        var waitBeforeStatusMs = 0L
        while (SystemClock.elapsedRealtime() < deadline) {
            coroutineContext.ensureActive()
            if (waitBeforeStatusMs > 0L) {
                val remaining = deadline - SystemClock.elapsedRealtime()
                if (remaining <= 0L) break
                delay(minOf(waitBeforeStatusMs, remaining))
                waitBeforeStatusMs = 0L
            }
            val current = readState() ?: return@withContext
            val job = current.optJSONObject("job")?.let { jobViewOf(it) } ?: return@withContext
            val (received, statusElapsedMs) = statusJob(job)
            val remote = received.copy(appName = received.appName ?: state.text("appName") ?: job.appName)
            val changed = remote.status != job.status ||
                remote.updatedAt != job.updatedAt ||
                remote.progressPercent != job.progressPercent ||
                remote.receivedBytes != job.receivedBytes ||
                remote.phaseCode != job.phaseCode
            state = saveJob(current.put("owner", owner()), remote)
            if (changed) {
                writeState(state)
                cacheJobs(listOf(remote) + cachedHistory().filter { it.jobId != remote.jobId })
            }
            when (remote.status) {
                "COMPLETED", "COMPLETED_PARTIAL" -> {
                    invalidatePreflightCache()
                    saveLocalResult(remote)
                    return@withContext
                }
                "FAILED", "REJECTED", "EXPIRED" -> {
                    invalidatePreflightCache()
                    return@withContext
                }
                "UPLOADING" -> {
                    state = sendRemaining(state)
                    val finished = jobViewOf(analysisPost(CloudOperation.APP_ANALYSIS_FINISH,
                        JSONObject()
                            .put("jobId", job.jobId)
                            .put("uploadToken", state.optString("uploadToken"))))
                    state = saveJob(readState() ?: state, finished)
                    writeState(state)
                    cacheJobs(listOf(finished) +
                        cachedHistory().filter { it.jobId != finished.jobId })
                    if (finished.terminal) {
                        invalidatePreflightCache()
                        return@withContext
                    }
                    // Long-poll server: next status call itself waits.
                    // Old server: space it out instead of asking at once.
                    if (statusLongPollSupported == false)
                        waitBeforeStatusMs = statusPollDelayMs(finished.status)
                }
                "UPLOADED", "QUEUED_FOR_ANALYSIS", "ANALYZING", "AWAITING_HUMAN" ->
                    // If the server held the long-poll, ask again right away;
                    // if it answered instantly (old server), poll spaced
                    // instead of the former fixed 12 s.
                    waitBeforeStatusMs = if (statusElapsedMs >= 2_000L) 0L
                        else statusPollDelayMs(remote.status)
                else -> throw IOException("APP_ANALYSIS_INVALID_STATE")
            }
        }
        throw IOException("APP_ANALYSIS_RETRY_SCHEDULED")
    }
}
