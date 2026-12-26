package com.ghostdeveloper.spdecode.cloud

import android.content.Context
import android.os.Build
import android.util.Base64
import com.ghostdeveloper.spdecode.BuildConfig
import com.ghostdeveloper.spdecode.ReleaseIntegrity
import com.ghostdeveloper.spdecode.NativeCommerceAuth
import com.ghostdeveloper.spdecode.AdsDirective
import com.ghostdeveloper.spdecode.parity.HcHccfgPort
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager
import com.google.android.gms.tasks.Task
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.coroutineContext
import java.io.IOException

/**
 * C4 composition adapter only. HTTPS I/O runs inside libspdecode.so.
 * Play Integrity's official Android SDK provides the classic nonce verdict.
 * Secrets of the actual decoders are NEVER compiled into this client.
 */
internal class CloudDecodeClient(context: Context) {
    private val app = context.applicationContext
    private val sessionMutex = CloudRequestProof.enrollmentMutex
    private data class ProbeSuccess(val digest:String,val text:String,
        val artifact:CompatibleExportArtifact?,val expiresAt:Long)
    @Volatile private var hcProbeSuccess:ProbeSuccess?=null
    private val standardLock = Mutex()
    private var standardProject = 0L
    private var standardProvider: StandardIntegrityManager.StandardIntegrityTokenProvider? = null
    private val standardManager by lazy { IntegrityManagerFactory.createStandard(app) }
    private val integrityManager by lazy { IntegrityManagerFactory.create(app) }

    /** Client-side defense-in-depth; the server selects the Play and hardware policy. */
    private fun requireLegalConsent() {
        if(!ReleaseIntegrity.isTrusted(app)) throw Failure("INTEGRITY_REJECTED",403)
        if(!CloudLegalConsent.accepted(app)) throw Failure("LEGAL_CONSENT_REQUIRED",403)
    }

    data class Diagnostic(val service:String,val format:String,val code:String)
    @Volatile var lastDiagnostic:Diagnostic?=null
        private set
    fun clearLastDiagnostic(){lastDiagnostic=null}

    data class Decoded(val rawText: String, val sourceBytes: Int? = null,
        val compatibleExport:JSONObject?=null, val ads:AdsDirective?=null)

    // Latest server ads directive. Several decode APIs return only the raw
    // text (String) for historical reasons, so the directive is also kept
    // here for the caller to consume once after a successful decode.
    @Volatile private var lastAdsDirective:AdsDirective?=null
    fun consumeAdsDirective():AdsDirective? {
        val directive=lastAdsDirective; lastAdsDirective=null; return directive
    }
    private fun parseAdsDirective(response:JSONObject):AdsDirective? {
        val ads=response.optJSONObject("ads")?:return null
        if(!ads.has("required"))return null
        val token=ads.optString("token").takeIf {
            it.matches(Regex("[A-Za-z0-9_-]{32,128}")) }
        return AdsDirective(
            required=ads.optBoolean("required",false),
            token=token,
            expiresAt=ads.optString("expiresAt").takeIf { it.isNotBlank() },
            reason=ads.optString("reason").takeIf { it.isNotBlank() },
        )
    }

    /** Presentation-only milestones: backend request details stay in native transport. */
    enum class TransferPhase { SENDING, PROCESSING, DOWNLOADING_RESULTS }

    class Failure(val code: String, val httpStatus: Int,
        val passwordSubmitted:Boolean=false,val hwidSubmitted:Boolean=false,
        val retryAfterMillis:Long=0L) :
        IOException("SP-DECODE CLOUD: $code")

    // Persistent cloud session: the bearer and its action-integrity
    // configuration survive process death inside the same AndroidKeyStore
    // AES-GCM vault as the catalog (noBackup, device-bound). It is only
    // restored with expiry headroom, and consent withdrawal / HTTP 401
    // delete it. A fresh challenge+attestation is still required whenever
    // no reusable session exists.
    private val sessionVault by lazy { ServerVpnSecureCache(app) }

    fun clearSession() {
        CloudNativeTransport.clearCachedSession()
        runCatching { sessionVault.delete(SESSION_RECORD) }
    }

    private fun restorePersistedSession():String? {
        val record=try {
            sessionVault.read(SESSION_RECORD)?.toString(Charsets.UTF_8)?.let(::JSONObject)
        }catch(_:Exception){null} ?: return null
        val access=record.optString("accessToken")
        val expiresAt=record.optLong("expiresAtMillis",0L)
        val now=System.currentTimeMillis()
        if(!access.matches(Regex("[A-Za-z0-9._-]{16,2048}")) ||
            !CatalogSyncPolicy.sessionReusable(expiresAt,now)) {
            runCatching { sessionVault.delete(SESSION_RECORD) }
            return null
        }
        CloudNativeTransport.cacheSession(access,(expiresAt-now)/1000L,
            record.optBoolean("actionIntegrityRequired",true))
        CloudNativeTransport.configureRasp(record.optBoolean("raspEnforce",false))
        CloudNativeTransport.configureAction(access,
            record.optLong("cloudProjectNumber",0L),
            record.optBoolean("actionIntegrityInline",false))
        return access
    }

    private fun persistSession(reply:JSONObject,access:String,seconds:Long) {
        runCatching {
            val record=JSONObject()
                .put("accessToken",access)
                .put("expiresAtMillis",System.currentTimeMillis()+seconds*1000L)
                .put("actionIntegrityRequired",
                    reply.optBoolean("actionIntegrityRequired",true))
                .put("raspEnforce",reply.optBoolean("raspEnforce",false))
                .put("cloudProjectNumber",
                    reply.optString("cloudProjectNumber").toLongOrNull()?:0L)
                .put("actionIntegrityInline",
                    reply.optString("actionIntegrityProtocol")=="inline-v2")
            sessionVault.write(SESSION_RECORD,
                record.toString().toByteArray(Charsets.UTF_8))
        }
    }

    /**
     * Idempotent catalog/sync read with exactly one 401 recovery: drop the
     * rejected session (RAM + vault), re-attest once, retry once. Decode,
     * support, ads and error-report operations never use this path, so a
     * non-idempotent request is never replayed.
     */
    private suspend fun authenticatedRead(operation:Int,input:JSONObject):JSONObject =
        try { extract(CloudNativeTransport.post(operation,input,session())) }
        catch(error:Failure) {
            if(error.httpStatus!=401)throw error
            clearSession()
            extract(CloudNativeTransport.post(operation,input,session()))
        }

    companion object {
        const val MAX_INPUT = 8 * 1024 * 1024
        private const val SESSION_RECORD="cloud-session-v1"
    }

    private fun extract(reply: CloudNativeTransport.Reply): JSONObject {
        // Native transport clears only the bearer that actually received HTTP 401.
        if (reply.status !in 200..299) {
            // A reply without a code keeps a status-specific code, so
            // diagnostics and the user text never collapse every
            // failure into one generic "service unavailable".
            val code = reply.body.optJSONObject("error")?.optString("code")
                ?.takeIf { it.matches(Regex("[A-Z][A-Z0-9_]{2,49}")) }
                ?: when(reply.status) {
                    400->"INVALID_REQUEST"; 401->"UNAUTHORIZED"
                    403->"FORBIDDEN"; 404->"NOT_FOUND"
                    408->"REQUEST_TIMEOUT"; 409->"CONFLICT"
                    413->"INPUT_TOO_LARGE"; 422->"INVALID_INPUT"
                    429->"RATE_LIMITED"; 500->"INTERNAL_ERROR"
                    502->"BAD_GATEWAY"; 503->"SERVICE_UNAVAILABLE"
                    504->"GATEWAY_TIMEOUT"
                    else->"HTTP_${reply.status}"
                }
            val retryAfter=reply.body.optJSONObject("error")?.optLong("retryAfterMillis",0L)?.coerceIn(0L,3_600_000L)?:0L
            throw Failure(code, reply.status,retryAfterMillis=retryAfter)
        }
        return reply.body
    }

    private suspend fun requestIntegrityToken(nonce: String): String =
        suspendCancellableCoroutine { cont ->
            if (!CloudNativeTransport.validPlayNonce(nonce)) {
                cont.resumeWithException(IOException("CLOUD_INVALID_NONCE"))
                return@suspendCancellableCoroutine
            }
            try {
                integrityManager.requestIntegrityToken(
                    IntegrityTokenRequest.builder().setNonce(nonce).build()
                ).addOnSuccessListener { response ->
                    if (cont.isActive) cont.resume(response.token())
                }.addOnFailureListener {
                    if (cont.isActive) cont.resumeWithException(IOException("CLOUD_INTEGRITY_UNAVAILABLE"))
                }
            } catch (_: Exception) {
                if (cont.isActive) cont.resumeWithException(IOException("CLOUD_INTEGRITY_UNAVAILABLE"))
            }
        }

    /** Installer package that put this APK on the device, if Android reports
     * one. Play installs report com.android.vending; sideloads usually
     * report nothing, which the server reads as unknown. */
    private fun installSource(): String? = runCatching {
        val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            app.packageManager.getInstallSourceInfo(app.packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            app.packageManager.getInstallerPackageName(app.packageName)
        }
        installer?.takeIf { it.matches(Regex("[A-Za-z0-9._]{1,255}")) }
    }.getOrNull()

    private suspend fun session(): String = sessionMutex.withLock {
        CloudNativeTransport.cachedSession().takeIf { it.isNotBlank() }
            ?.let { return@withLock it }
        restorePersistedSession()?.let { return@withLock it }
        // No fallback to local decryptors when attestation or networking fails.
        val challenge = withContext(Dispatchers.IO) {
            extract(CloudNativeTransport.post(CloudOperation.CHALLENGE,
                JSONObject().put("publicKey", CloudRequestProof.publicKey())))
        }
        val nonce = challenge.getString("nonce")
        val challengeId = challenge.getString("challengeId")
        val playRequired = challenge.optBoolean("integrityRequired", true)
        if (!CloudNativeTransport.validClassicChallenge(
                nonce,challengeId,challenge.optString("apiVersion")))
            throw IOException("CLOUD_INVALID_NONCE")
        // Play tokens are optional only when authenticated server policy permits it.
        // Hardware attestation remains mandatory when Play is observed or disabled.
        val certificates = if (challenge.optBoolean("keyAttestationRequired", false)) {
            withContext(Dispatchers.IO) { CloudRequestProof.attest(
                challenge.getString("attestationChallenge"), challenge.getString("hardwareLevel")) }
        } else null
        val verdict = if (playRequired) try {
            withTimeout(30_000L) {requestIntegrityToken(CloudRequestProof.integrityNonce(nonce, challengeId))}
        }catch(_:TimeoutCancellationException){throw IOException("CLOUD_INTEGRITY_UNAVAILABLE")}
        else if (challenge.optBoolean("integrityRequested",false)) {
            try { withTimeout(8_000L) { requestIntegrityToken(CloudRequestProof.integrityNonce(nonce,challengeId)) } }
            catch(error:CancellationException) { coroutineContext.ensureActive(); "" }
            catch(_:Exception) { "" }
        } else ""
        coroutineContext.ensureActive()
        val operation = CloudOperation.SESSION
        // Session admission uses only the authenticated challenge, proof and
        // Play/Keystore verdict. Installer/version metadata is sent only on
        // decode requests; it must never change the strict admission schema.
        val body = JSONObject().put("challengeId",challengeId).put("integrityToken",verdict)
        if (certificates != null) body.put("publicKey", CloudRequestProof.publicKey()).put("certificateChain", certificates)
        val reply=withContext(Dispatchers.IO) {
            extract(CloudNativeTransport.post(operation,body))
        }
        // This response has been authenticated by native HPKE. The mode only
        // controls supplemental local RASP; the server still checks every proof.
        CloudNativeTransport.configureRasp(reply.optBoolean("raspEnforce", false))
        val access = reply.getString("accessToken")
        val seconds = reply.getLong("expiresIn")
        CloudNativeTransport.cacheSession(access,seconds,
            reply.optBoolean("actionIntegrityRequired",true))
        CloudNativeTransport.configureAction(access,reply.optString("cloudProjectNumber").toLongOrNull()?:0L,
            reply.optString("actionIntegrityProtocol")=="inline-v2")
        persistSession(reply,access,seconds)
        access
    }

    private suspend fun <T> awaitPlay(task: Task<T>): T = suspendCancellableCoroutine { cont ->
        task.addOnSuccessListener { if (cont.isActive) cont.resume(it) }
            .addOnFailureListener { if (cont.isActive) cont.resumeWithException(IOException("CLOUD_INTEGRITY_UNAVAILABLE")) }
    }

    private suspend fun protectedPost(operation: Int, payload: JSONObject, bearer: String,
                                      attachment:ByteArray?=null): CloudNativeTransport.Reply {
        val exact = JSONObject(payload.toString())
        val prepared=CloudNativeTransport.prepare(operation,exact,attachment)
        try {
        if (!CloudNativeTransport.actionIntegrityRequired(bearer)) return CloudNativeTransport.post(operation,exact,bearer,prepared=prepared)
        // Standard Integrity is bound to the final encrypted bytes, NOT to a
        // separately serialized plaintext JSON document. The same prepared
        // ciphertext is reused after the challenge; never seal it twice.
        val binding = CloudNativeTransport.inlineAction(operation,prepared.wire,bearer)
        val challenge = if(binding.has("requestHash")) binding else {
            val hash = CloudNativeTransport.requestHashHex(prepared.wire)
            extract(CloudNativeTransport.post(CloudOperation.ACTION_CHALLENGE,
                JSONObject().put("operation", operation).put("bodySha256", hash), bearer))
        }
        val project = challenge.getString("cloudProjectNumber").toLongOrNull()
            ?.takeIf { it > 0L } ?: throw IOException("CLOUD_INTEGRITY_UNAVAILABLE")
        val requestHash = challenge.getString("requestHash")
        val id = challenge.getString("challengeId")
        if (!CloudNativeTransport.validActionChallenge(requestHash,id,project))
            throw IOException("CLOUD_INVALID_NONCE")
        val provider = standardLock.withLock {
            if (standardProvider == null || standardProject != project) {
                standardProvider = withTimeout(60_000L) { awaitPlay(standardManager.prepareIntegrityToken(
                    StandardIntegrityManager.PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(project).build())) }
                standardProject = project
            }
            checkNotNull(standardProvider)
        }
        val integrity = try { withTimeout(30_000L) { awaitPlay(provider.request(
            StandardIntegrityManager.StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build())).token() } }
        catch (error: Exception) {
            standardLock.withLock { standardProvider = null }
            throw error
        }
        coroutineContext.ensureActive()
        return CloudNativeTransport.post(operation, exact, bearer, id, integrity, prepared=prepared)
        } finally { prepared.discard() }
    }

    /**
     * Detailed error reporting gate (Pedro, 2026-12-21): every failed
     * file/text/cloud/server-vpn decode queues one sanitized report
     * (section/app/route/variant/exact code) for the server panel. The
     * user message is unchanged. Expected credential responses and
     * integrity/consent rejections are never reported; a modified build
     * cannot send anything because ErrorDiagnostics drops the queue when
     * the signer is untrusted and sending rides the attested session.
     * Queue-only here: the session may be what just failed, so the queue
     * is flushed after the next successful decode or app start.
     */
    private suspend fun decode(operation: Int, payload: JSONObject, attachment:ByteArray?=null,
                               onPhase:suspend (TransferPhase)->Unit = {}): Decoded {
        try {
            // Transient 503s (service/engine/provider momentarily
            // unavailable or busy) are retried a few times with short
            // backoff instead of failing the user at once; every other
            // failure surfaces immediately with its own message. Only
            // the final failure is reported, once.
            var retries=0
            while(true) {
                try {
                    val decoded=decodeInternal(operation,payload,attachment,onPhase)
                    // Error reports ride in the background: delivering
                    // the result never waits on telemetry.
                    CoroutineScope(SupervisorJob()+Dispatchers.IO).launch {
                        ErrorDiagnostics.flush(app,this@CloudDecodeClient)
                    }
                    return decoded
                }catch(failure:Failure) {
                    if(!CloudDecodeRetryPolicy.shouldRetry(failure.code,
                            failure.httpStatus,retries,failure.retryAfterMillis))
                        throw failure
                    val backoff=CloudDecodeRetryPolicy.backoffMillis(
                        retries,failure.retryAfterMillis)
                    retries++
                    kotlinx.coroutines.delay(
                        backoff+kotlin.random.Random.nextLong(250L))
                    coroutineContext.ensureActive()
                }
            }
        } catch(error:CancellationException) {
            throw error
        } catch(error:Exception) {
            reportDecodeFailure(operation,payload,error)
            throw error
        } catch(error:OutOfMemoryError) {
            reportDecodeFailure(operation,payload,error)
            throw error
        }
    }

    private fun reportDecodeFailure(operation:Int,payload:JSONObject,error:Throwable) {
        val failure=error as? Failure
        if(failure!=null && (CloudCredentialPolicy.expectedCredentialResponse(failure.code) ||
            failure.code=="INTEGRITY_REJECTED" ||
            failure.code=="LEGAL_CONSENT_REQUIRED")) return
        val (section,kind,appSlug,variant)=when(operation){
            CloudOperation.FILE->listOf("files","file",
                payload.optString("format","unknown"),payload.optString("format","unknown"))
            CloudOperation.TEXT->{
                val scheme=payload.optString("text").substringBefore("://","")
                    .lowercase().takeIf{it.matches(Regex("[a-z0-9][a-z0-9._-]{0,31}"))}
                    ?: "text"
                listOf("text","text","unknown",scheme)
            }
            CloudOperation.IMPORT_CLOUD->listOf("cloud","cloud",
                payload.optString("provider","unknown"),payload.optString("provider","unknown"))
            CloudOperation.IMPORT_HTTP_CUSTOM->listOf("cloud","cloud","http-custom","hc")
            CloudOperation.IMPORT_CATALOG->listOf("server-vpn","server-vpn","nur-tunnel","catalog")
            CloudOperation.DECODE_SERVER->listOf("server-vpn","server-vpn",
                payload.optString("id","unknown"),"live")
            else->listOf("other","decode","unknown","unknown")
        }
        ErrorDiagnostics.record(app,section,appSlug,kind,variant,
            ErrorDiagnostics.codeFor(error,"DECODE_ERROR"))
    }

    private suspend fun decodeInternal(operation: Int, payload: JSONObject, attachment:ByteArray?=null,
                               onPhase:suspend (TransferPhase)->Unit = {}): Decoded {
        require(BuildConfig.SPDECODE_CLOUD_ENABLED) { "CLOUD_DISABLED" }
        withContext(Dispatchers.IO) { requireLegalConsent() }
        coroutineContext.ensureActive()
        lastDiagnostic=null
        onPhase(TransferPhase.SENDING)
        val bearer = session()
        val streakAuth=NativeCommerceAuth(app)
        val streakAccount=streakAuth.cachedAccountId()
        val requestPayload=JSONObject(payload.toString())
        // Catalog decodes (Nur/server) carry the account token too; the
        // server strips it and never attaches a per-device directive to a
        // shared-cache catalog response.
        if(operation in setOf(CloudOperation.FILE,CloudOperation.TEXT,
                CloudOperation.IMPORT_CLOUD,CloudOperation.IMPORT_CATALOG,
                CloudOperation.DECODE_SERVER))
            streakAuth.sessionToken()?.let{requestPayload.put("accountToken",it)}
        // Tester detection (optional for the server): install origin plus the
        // app version, on the same decode requests that carry the account
        // token. The server reads and strips these fields before validation
        // and before the worker sees the payload; old servers ignore extras.
        if(operation in setOf(CloudOperation.FILE,CloudOperation.TEXT,CloudOperation.IMPORT_CLOUD)) {
            installSource()?.let{requestPayload.put("installerPackage",it)}
            requestPayload.put("versionName",BuildConfig.SPDECODE_PROTOCOL_VERSION)
            requestPayload.put("versionCode",BuildConfig.VERSION_CODE)
        }
        onPhase(TransferPhase.PROCESSING)
        coroutineContext.ensureActive()
        val response = try {
            withContext(Dispatchers.IO) {
                // Never store request payloads or credentials in a diagnostic.
                requireLegalConsent()
                extract(protectedPost(operation,requestPayload,bearer,attachment))
            }
        }catch(failure:Failure) {
            // Only whitelisted enum-like codes and known format labels are retained in RAM.
            if(!CloudCredentialPolicy.expectedCredentialResponse(failure.code) &&
                failure.httpStatus>=400 &&
                failure.code.matches(Regex("[A-Z][A-Z0-9_]{2,49}"))) {
                val service=when(operation){
                    CloudOperation.IMPORT_CLOUD->"httpInjector"
                    CloudOperation.DECODE_SERVER,CloudOperation.IMPORT_CATALOG->"serverVpn"
                    else->"files"
                }
                val raw=when(service){
                    "httpInjector"->"ehi"
                    "serverVpn"->payload.optString("id","nur-catalog")
                    else->payload.optString("format",if(operation == CloudOperation.TEXT)"text" else "other")
                }
                val safe=raw.takeIf{it.matches(Regex("[a-z0-9][a-z0-9._-]{0,31}"))}?:"other"
                lastDiagnostic=Diagnostic(service,safe,failure.code)
            }
            throw failure
        }
        coroutineContext.ensureActive()
        onPhase(TransferPhase.DOWNLOADING_RESULTS)
        val decoded=decodedResponse(operation,payload,response)
        runCatching{streakAccount?.let{StreakReminders.sync(app,it,response.optJSONObject("streak"))}}
        return decoded
    }

    /**
     * Single gate for every decode result. A complete result carries
     * isPartial strictly false or omits it (a missing flag is never
     * assumed true); an honest partial (isPartial strictly true) is
     * accepted only under CloudPartialResultPolicy. Accepted partials
     * are delivered exactly like complete results: no warning, dialog
     * or result-screen notice (Pedro, 2026-12-20).
     */
    private fun decodedResponse(operation:Int,payload:JSONObject,response:JSONObject):Decoded {
        if (!CloudPartialResultPolicy.acceptsComplete(response) &&
            !CloudPartialResultPolicy.allows(operation,payload,response))
            throw IOException("CLOUD_PARTIAL_RESULT_REJECTED")
        val text = response.opt("rawText") as? String
            ?:throw IOException("CLOUD_MISSING_RESULT")
        if (text.isBlank()) throw IOException("CLOUD_EMPTY_RESULT")
        val isMkk=operation==CloudOperation.DECODE_SERVER &&
            payload.optString("id")=="mkk-hyper"
        val maximum=if(isMkk)32*1024*1024 else 4*1024*1024
        if(text.length>maximum || text.toByteArray(Charsets.UTF_8).size>maximum)
            throw IOException("CLOUD_RESULT_TOO_LARGE")
        if(isMkk) {
            // A large MKK result must be a complete JSON document, never an
            // HTML response, truncated result or arbitrary diagnostic string.
            val document=try{JSONObject(text)}
                catch(_:Exception){throw IOException("CLOUD_INVALID_JSON")}
            if(document.optString("provider")!="mkk-hyper" ||
                document.optJSONArray("sources")?.length()!=4 ||
                response.optJSONObject("structuredJson")?.optString("provider")!="mkk-hyper")
                throw IOException("CLOUD_INVALID_JSON")
        }
        val ads=parseAdsDirective(response)
        lastAdsDirective=ads
        return Decoded(text,response.optInt("sourceBytes",0).takeIf { it > 0 },
            response.optJSONObject("compatibleExport"),ads)
    }

    /**
     * Server-side requirement probe: never decrypt HCCFG headers locally.
     * Existing password/HWID dialog is opened only when the real Cloud worker
     * returns a sanitized lock requirement. A successful result is reused once in RAM.
     */
    suspend fun inspectHcRequirements(bytes:ByteArray,
        onPhase:suspend (TransferPhase)->Unit = {}):HcHccfgPort.Requirements? =
        try {
            var artifact:CompatibleExportArtifact?=null
            val text=decodeFile("hc",bytes,onCompatibleExport={artifact=it},onPhase=onPhase)
            hcProbeSuccess=ProbeSuccess(CompatibleExportArtifact.digest(bytes),text,artifact,
                android.os.SystemClock.elapsedRealtime()+60_000L)
            null
        }catch(failure:Failure) {
            val flags=when(failure.code) {
                "PASSWORD_REQUIRED"->true to false
                "HWID_REQUIRED"->false to true
                "HWID_PASSWORD_REQUIRED"->true to true
                else->throw failure
            }
            HcHccfgPort.Requirements(
                passwordRequired=flags.first,
                hwidRequired=flags.second,
                headerAuthenticated=false,
                schema=0,
                schedule="cloud",
            )
        }

    suspend fun decodeFile(format: String, bytes: ByteArray,
                           password: ByteArray? = null, hwid: String? = null,
                           allowPasswordFromCatalog: Boolean = false,
                           onCompatibleExport:((CompatibleExportArtifact?)->Unit)?=null,
                           onPhase:suspend (TransferPhase)->Unit = {}): String {
        if (bytes.isEmpty() || bytes.size > MAX_INPUT) throw IOException("CLOUD_INVALID_INPUT")
        // Match the validated Unicode suffix contract, not a frozen ASCII list.
        // The server still decides whether a decoder for the suffix exists.
        if (format.isBlank() || !format.matches(Regex("[\\p{L}\\p{N}._-]{1,64}")))
            throw IOException("CLOUD_INVALID_FORMAT")
        // Future password-capable engines may be announced by a validated remote
        // format snapshot. The worker independently enforces its own allowlist.
        if ((password != null && (!(CloudCredentialPolicy.fileAcceptsPassword(format) ||
                allowPasswordFromCatalog) || password.isEmpty() || password.size>4096)) ||
            (hwid != null && format != "hc"))
            throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
        if(format=="hc" && password==null && hwid==null) {
            val cached=hcProbeSuccess
            hcProbeSuccess=null
            if(cached!=null && android.os.SystemClock.elapsedRealtime()<cached.expiresAt &&
                cached.digest==CompatibleExportArtifact.digest(bytes)) {
                requireLegalConsent()
                onCompatibleExport?.invoke(cached.artifact)
                // A successful probe already downloaded this authenticated result.
                onPhase(TransferPhase.DOWNLOADING_RESULTS)
                return cached.text
            }
        }
        val body = JSONObject()
            .put("format", format)
        val isRecipientNpvs=format=="npvs" &&
            NpvsRecipientProbe.fingerprints(bytes).isNotEmpty()
        // The signed NPVS recipient envelope is mutually exclusive with
        // passphrase protection. Never silently overwrite recipientKey.
        if(isRecipientNpvs && (password!=null || hwid!=null))
            throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
        val recipient=if(isRecipientNpvs) NpvsRecipientPicker.choose(app,bytes) else null
        val credentials=JSONObject()
        if(recipient!=null)credentials.put("recipientKey",recipient)
        if(password!=null)credentials.put("password",String(password,Charsets.UTF_8))
        if(hwid!=null)credentials.put("hwid",hwid)
        if(credentials.length()>0)body.put("credentials",credentials)
        if(onCompatibleExport!=null) {
            // The server decides export availability in this same decode response.
            val locale=app.resources.configuration.locales[0].language
            body.put("compatibleExport",JSONObject().put("profile",CompatibleExportArtifact.PROFILE)
                .put("language",if(locale=="es")"es" else "en"))
        }
        val decoded=decode(CloudOperation.FILE,body,bytes,onPhase)
        val artifact=if(onCompatibleExport!=null)runCatching {
            CompatibleExportArtifact.parse(decoded.compatibleExport,format,decoded.rawText,
                CompatibleExportArtifact.digest(bytes))
        }.getOrNull() else null
        onCompatibleExport?.invoke(artifact)
        return decoded.rawText
    }

    suspend fun generateNpvsIdentity():JSONObject {
        require(BuildConfig.SPDECODE_CLOUD_ENABLED)
        requireLegalConsent()
        val bearer=session()
        val result=withContext(Dispatchers.IO){
            requireLegalConsent()
            extract(protectedPost(CloudOperation.IDENTITY,
                JSONObject().put("consent",true),bearer)).getJSONObject("identity")
        }
        NpvsIdentityVault.validate(result)
        require(result.optString("source")=="generated" && result.optString("kind")=="keypair")
        return result
    }

    suspend fun decodeText(text: String, password: ByteArray? = null,
                           onPhase:suspend (TransferPhase)->Unit = {},
                           routes:List<CloudTextRoute> = emptyList()): String {
        if(HttpCustomCloudReference.matches(text)) {
            if(password!=null)throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
            return decodeHttpCustomReference(text,onPhase)
        }
        if(OneSshCloudReference.matches(text)) {
            if(password!=null)throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
            return decodeOneSshReference(text,onPhase)
        }
        if(SshTunnelCloudReference.matches(text)) {
            if(password!=null)throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
            return decodeSshTunnelReference(text,onPhase)
        }
        if(password != null && (!CloudCredentialPolicy.textAcceptsPassword(text,routes) ||
                password.isEmpty() || password.size > 4096))
            throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
        val body=JSONObject().put("text",text)
        if(password!=null)body.put("credentials",
            JSONObject().put("password",String(password,Charsets.UTF_8)))
        return decode(CloudOperation.TEXT,body,onPhase=onPhase).rawText
    }

    /**
     * OneSSH cloud link (https vendor URL or explicit onessh-cloud forms).
     * The HWID is collected BEFORE the server fetches anything: fetching
     * with a wrong HWID could burn a one-import link. If the fetched lock
     * also needs the exporter password, the server caches it for 10 minutes
     * keyed by code+HWID, so the password retry does not re-download.
     */
    private suspend fun decodeOneSshReference(reference:String,
        onPhase:suspend (TransferPhase)->Unit = {}):String {
        lastDiagnostic=null
        require(BuildConfig.SPDECODE_CLOUD_ENABLED)
        requireLegalConsent()
        val credentials=HttpCustomCloudPrompt.ask(false,true,"OneSSH Cloud.onessh",
            hwidPattern=Regex("[A-Za-z0-9-]{4,128}"),hwidMaxLength=128,
            appName="OneSSH")
            ?:throw CancellationException("Cloud import cancelled")
        val hwid=credentials.hwid?.trim().orEmpty()
        if(hwid.isEmpty())throw IOException("CLOUD_INVALID_INPUT")
        suspend fun submit(password:ByteArray?):String {
            val creds=JSONObject().put("hwid",hwid)
            if(password!=null)creds.put("password",String(password,Charsets.UTF_8))
            val body=JSONObject().put("text",reference.trim()).put("credentials",creds)
            return decode(CloudOperation.TEXT,body,onPhase=onPhase).rawText
        }
        return try {
            submit(null)
        }catch(failure:Failure) {
            if(failure.code!="PASSWORD_REQUIRED")
                throw failure
            val retry=HttpCustomCloudPrompt.ask(true,false,"OneSSH Cloud.onessh",appName="OneSSH")
                ?:throw CancellationException("Cloud import cancelled")
            try { submit(retry.password) }
            finally { retry.password?.fill(0) }
        }
    }

    /** SSH Tunnel one-time cloud link: the fragment key rides inside
     * the authenticated text request; the server claims the envelope,
     * decodes it and only then completes (burns) the link, cancelling
     * the reservation on any failure. No HWID/password prompt: the key
     * is already in the link. Device-bound links return
     * UNSUPPORTED_VARIANT from the server. */
    private suspend fun decodeSshTunnelReference(reference:String,
        onPhase:suspend (TransferPhase)->Unit = {}):String {
        lastDiagnostic=null
        require(BuildConfig.SPDECODE_CLOUD_ENABLED)
        requireLegalConsent()
        val body=JSONObject().put("text",reference.trim())
        return decode(CloudOperation.TEXT,body,onPhase=onPhase).rawText
    }

    private suspend fun decodeHttpCustomReference(reference:String,
        onPhase:suspend (TransferPhase)->Unit = {}):String {
        lastDiagnostic=null
        require(BuildConfig.SPDECODE_CLOUD_ENABLED)
        requireLegalConsent()
        val payload=JSONObject().put("reference",reference.trim()).put("consent",true).put("decode",true)
        val streakAuth=NativeCommerceAuth(app)
        val streakAccount=streakAuth.cachedAccountId()
        streakAuth.sessionToken()?.let{payload.put("accountToken",it)}
        // Tester detection (optional for the server): install origin plus the
        // app version, same contract as the decode payloads. The server reads
        // and strips these fields before validation.
        installSource()?.let{payload.put("installerPackage",it)}
        payload.put("versionName",BuildConfig.SPDECODE_PROTOCOL_VERSION)
        payload.put("versionCode",BuildConfig.VERSION_CODE)
        onPhase(TransferPhase.SENDING)
        val bearer=session()
        onPhase(TransferPhase.PROCESSING)
        val reply=withContext(Dispatchers.IO){
            requireLegalConsent()
            extract(protectedPost(CloudOperation.IMPORT_HTTP_CUSTOM,payload,bearer))
        }
        coroutineContext.ensureActive()
        onPhase(TransferPhase.DOWNLOADING_RESULTS)
        if(reply.optString("status")=="success"){
            val decoded=decodedResponse(CloudOperation.IMPORT_HTTP_CUSTOM,payload,reply)
            runCatching{streakAccount?.let{StreakReminders.sync(app,it,reply.optJSONObject("streak"))}}
            return decoded.rawText
        }
        val locks=when(reply.optString("code")){
            "PASSWORD_REQUIRED"->true to false
            "HWID_REQUIRED"->false to true
            "HWID_PASSWORD_REQUIRED"->true to true
            else->throw IOException("CLOUD_INVALID_JSON")
        }
        if(reply.optString("status")!="credentials_required" ||
            reply.optString("kind")!="encrypted_file" || reply.optString("format")!="hc")
            throw IOException("CLOUD_INVALID_JSON")
        val encoded=reply.getString("dataBase64")
        if(encoded.isEmpty() || encoded.length>4*((MAX_INPUT+2)/3) ||
            encoded.length%4!=0 || !encoded.matches(Regex("[A-Za-z0-9+/]+={0,2}")))
            throw IOException("CLOUD_INVALID_INPUT")
        val bytes=try{Base64.decode(encoded,Base64.NO_WRAP)}
            catch(_:IllegalArgumentException){throw IOException("CLOUD_INVALID_INPUT")}
        if(bytes.isEmpty() || bytes.size>MAX_INPUT || reply.optInt("sourceBytes")!=bytes.size ||
            Base64.encodeToString(bytes,Base64.NO_WRAP)!=encoded){
            bytes.fill(0);throw IOException("CLOUD_INVALID_INPUT")
        }
        try {
            val credentials=HttpCustomCloudPrompt.ask(locks.first,locks.second)
                ?:throw CancellationException("Cloud import cancelled")
            try {return decodeFile("hc",bytes,credentials.password,credentials.hwid,
                onPhase=onPhase)}
            catch(failure:Failure){throw Failure(failure.code,failure.httpStatus,
                credentials.password!=null,credentials.hwid!=null)}
            finally{credentials.password?.fill(0)}
        }finally{bytes.fill(0)}
    }

    /**
     * Hex Custom 10.6.7 online: download once on the server and decode there.
     * A password-protected HXS3 container is returned encrypted in RAM only,
     * then sent with the entered password to the same .hexcm worker route.
     * The old Hex Tunnel .hexcm variant needs no password and also works.
     */
    private suspend fun decodeHexCustomReference(reference:String,
        onPhase:suspend (TransferPhase)->Unit = {}):String {
        lastDiagnostic=null
        require(BuildConfig.SPDECODE_CLOUD_ENABLED)
        requireLegalConsent()
        val payload=JSONObject().put("provider","hexcustom")
            .put("reference",reference.trim()).put("consent",true).put("decode",true)
        val streakAuth=NativeCommerceAuth(app)
        val streakAccount=streakAuth.cachedAccountId()
        streakAuth.sessionToken()?.let{payload.put("accountToken",it)}
        installSource()?.let{payload.put("installerPackage",it)}
        payload.put("versionName",BuildConfig.SPDECODE_PROTOCOL_VERSION)
        payload.put("versionCode",BuildConfig.VERSION_CODE)
        onPhase(TransferPhase.SENDING)
        val bearer=session()
        onPhase(TransferPhase.PROCESSING)
        val reply=withContext(Dispatchers.IO) {
            requireLegalConsent()
            extract(protectedPost(CloudOperation.IMPORT_CLOUD,payload,bearer))
        }
        coroutineContext.ensureActive()
        onPhase(TransferPhase.DOWNLOADING_RESULTS)
        if(reply.optString("status")=="success") {
            val decoded=decodedResponse(CloudOperation.IMPORT_CLOUD,payload,reply)
            runCatching{streakAccount?.let{StreakReminders.sync(app,it,reply.optJSONObject("streak"))}}
            return decoded.rawText
        }
        if(reply.optString("status")!="credentials_required" ||
            reply.optString("kind")!="encrypted_file" ||
            reply.optString("format")!="hexcm" ||
            reply.optString("code")!="PASSWORD_REQUIRED")
            throw IOException("CLOUD_INVALID_JSON")
        val encoded=reply.getString("dataBase64")
        if(encoded.isEmpty() || encoded.length>4*((MAX_INPUT+2)/3) ||
            encoded.length%4!=0 || !encoded.matches(Regex("[A-Za-z0-9+/]+={0,2}")))
            throw IOException("CLOUD_INVALID_INPUT")
        val bytes=try{Base64.decode(encoded,Base64.NO_WRAP)}
            catch(_:IllegalArgumentException){throw IOException("CLOUD_INVALID_INPUT")}
        if(bytes.isEmpty() || bytes.size>MAX_INPUT || bytes.size!=reply.optInt("sourceBytes") ||
            bytes.size<74 || !bytes.copyOfRange(0,4).contentEquals("HXS3".toByteArray(Charsets.US_ASCII)) ||
            bytes[4]!=3.toByte() || (bytes[5].toInt() and 1)==0 ||
            Base64.encodeToString(bytes,Base64.NO_WRAP)!=encoded) {
            bytes.fill(0)
            throw IOException("CLOUD_INVALID_INPUT")
        }
        try {
            val credentials=HttpCustomCloudPrompt.ask(true,false,"Hex Custom Cloud.hexcm",appName="Hex Custom")
                ?:throw CancellationException("Cloud import cancelled")
            try {
                val password=credentials.password?:throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
                return decodeFile("hexcm",bytes,password=password,onPhase=onPhase)
            }catch(failure:Failure){
                throw Failure(failure.code,failure.httpStatus,
                    credentials.password!=null,false)
            }finally{ credentials.password?.fill(0) }
        }finally{ bytes.fill(0) }
    }

    /** Tunneltweak Cloud UUID: authenticate with V2, download once via the
     * allowlisted VPS broker, and decode the Cloud wrapper in Python.
     * TTPBE1 password prompts reuse the existing RAM-only .tut path.
     * No vendor host, decrypted profile, or secret is stored in Android. */
    private suspend fun decodeTunneltweakReference(reference:String,
        onPhase:suspend (TransferPhase)->Unit = {}):String {
        lastDiagnostic=null
        require(BuildConfig.SPDECODE_CLOUD_ENABLED)
        requireLegalConsent()
        val payload=JSONObject().put("provider","tunneltweak")
            .put("reference",reference.trim()).put("consent",true)
        // Keep the established decode-only account/streak/tester contract.
        // These fields are stripped by the server after authenticated HPKE;
        // they are NEVER attached to op 1/2 admission.
        val streakAuth=NativeCommerceAuth(app)
        val streakAccount=streakAuth.cachedAccountId()
        streakAuth.sessionToken()?.let{payload.put("accountToken",it)}
        installSource()?.let{payload.put("installerPackage",it)}
        payload.put("versionName",BuildConfig.SPDECODE_PROTOCOL_VERSION)
        payload.put("versionCode",BuildConfig.VERSION_CODE)
        onPhase(TransferPhase.SENDING)
        val bearer=session()
        onPhase(TransferPhase.PROCESSING)
        val reply=withContext(Dispatchers.IO) {
            requireLegalConsent()
            extract(protectedPost(CloudOperation.IMPORT_CLOUD,payload,bearer))
        }
        coroutineContext.ensureActive()
        onPhase(TransferPhase.DOWNLOADING_RESULTS)
        if(reply.optString("status")=="success") {
            val decoded=decodedResponse(CloudOperation.IMPORT_CLOUD,payload,reply)
            runCatching{streakAccount?.let{StreakReminders.sync(app,it,reply.optJSONObject("streak"))}}
            return decoded.rawText
        }
        if(reply.optString("status")!="credentials_required" ||
           reply.optString("kind")!="encrypted_file" ||
           reply.optString("format")!="tut" ||
           reply.optString("code")!="PASSWORD_REQUIRED")
            throw IOException("CLOUD_INVALID_JSON")
        val encoded=reply.getString("dataBase64")
        if(encoded.isEmpty() || encoded.length>4*((MAX_INPUT+2)/3) ||
           encoded.length%4!=0 || !encoded.matches(Regex("[A-Za-z0-9+/]+={0,2}")))
            throw IOException("CLOUD_INVALID_INPUT")
        val bytes=try{Base64.decode(encoded,Base64.NO_WRAP)}
            catch(_:IllegalArgumentException){throw IOException("CLOUD_INVALID_INPUT")}
        if(bytes.isEmpty() || bytes.size>MAX_INPUT || bytes.size!=reply.optInt("sourceBytes") ||
           Base64.encodeToString(bytes,Base64.NO_WRAP)!=encoded) {
            bytes.fill(0)
            throw IOException("CLOUD_INVALID_INPUT")
        }
        try {
            val wrapper=runCatching{JSONObject(bytes.toString(Charsets.UTF_8))}.getOrNull()
            if(wrapper==null || wrapper.optString("config").isBlank())
                throw IOException("CLOUD_INVALID_JSON")
            val credentials=HttpCustomCloudPrompt.ask(true,false,"Tunneltweak Cloud.tut",appName="Tunneltweak")
                ?:throw CancellationException("Cloud import cancelled")
            try {
                val password=credentials.password?:throw IOException("CLOUD_CREDENTIALS_NOT_ALLOWED")
                return decodeFile("tut",bytes,password=password,onPhase=onPhase)
            }catch(failure:Failure){
                throw Failure(failure.code,failure.httpStatus,credentials.password!=null,false)
            }finally{credentials.password?.fill(0)}
        }finally{bytes.fill(0)}
    }

    suspend fun decodeHttpInjectorCloud(reference: String,
        onPhase:suspend (TransferPhase)->Unit = {}): String =
        decode(CloudOperation.IMPORT_CLOUD,
            JSONObject().put("reference",reference).put("consent",true),onPhase=onPhase).rawText

    /** The broker, not Android, selects external service URLs or worker code. */
    suspend fun decodeOnlineReference(provider:String,reference:String,
        onPhase:suspend (TransferPhase)->Unit = {}):String =
        when(provider) {
            "hc" -> decodeHttpCustomReference(reference,onPhase)
            "hexcustom" -> decodeHexCustomReference(reference,onPhase)
            "tunneltweak" -> decodeTunneltweakReference(reference,onPhase)
            "ehi" -> decodeHttpInjectorCloud(reference,onPhase)
            "onessh" -> decodeOneSshReference(reference,onPhase)
            "sshtunnel" -> decodeSshTunnelReference(reference,onPhase)
            else -> decode(CloudOperation.IMPORT_CLOUD,JSONObject()
                .put("provider",provider).put("reference",reference)
                .put("consent",true),onPhase=onPhase).rawText
        }

    suspend fun decodeNurCatalog(onPhase:suspend (TransferPhase)->Unit = {}): Decoded =
        decode(CloudOperation.IMPORT_CATALOG,JSONObject().put("consent",true),onPhase=onPhase)

    /** Release notes use the authenticated V2 transport. */
    suspend fun whatsNew(knownVersion:Int,locale:String):JSONObject = withContext(Dispatchers.IO) {
        requireLegalConsent()
        require(knownVersion in 0..999999999)
        require(locale.matches(Regex("[A-Za-z-]{2,16}")))
        authenticatedRead(CloudOperation.WHATS_NEW,
            JSONObject().put("knownVersion",knownVersion).put("locale",locale))
    }

    /** Retry only transient transport/capacity errors, never invalid input,
     * authorization, integrity, or unexpected provider responses. Each retry
     * uses a fresh HPKE request and proof; cancellation remains cooperative.
     */
    private suspend fun catalogMetadataRequest(operation:Int,input:JSONObject):JSONObject {
        var retries=0
        while(true) {
            try {return authenticatedRead(operation,input)}
            catch(error:Failure) {
                if(retries>=3 || error.httpStatus !in setOf(429,500,502,503,504) ||
                    error.code !in setOf("RATE_LIMITED","SERVICE_UNAVAILABLE","ENGINE_UNAVAILABLE"))
                    throw error
                val backoff=if(error.httpStatus==429)
                    maxOf(10_000L,error.retryAfterMillis)
                else 750L*(1L shl retries)
                retries++
                kotlinx.coroutines.delay(backoff+kotlin.random.Random.nextLong(250L))
            }
        }
    }

    suspend fun catalogManifest(knownVersion:Int,snapshotId:String?):JSONObject = withContext(Dispatchers.IO) {
        requireLegalConsent()
        val input=JSONObject().put("knownVersion",knownVersion)
        if(snapshotId!=null)input.put("snapshotId",snapshotId)
        catalogMetadataRequest(CloudOperation.CATALOG_MANIFEST,input)
    }

    suspend fun catalogChunk(input:JSONObject):JSONObject = withContext(Dispatchers.IO) {
        requireLegalConsent()
        catalogMetadataRequest(CloudOperation.CATALOG_CHUNK,input)
    }

    /** Legacy single-envelope catalog. [knownIconSha256] lists icons the
     * caller already holds hash-verified in its vault, so the server only
     * bundles the missing ones; empty keeps the complete bundle. A server
     * predating the field rejects it (unknown key / old body limit), so one
     * retry without hashes keeps either deployment order working. */
    suspend fun serverVpnCatalog(knownVersion:Int,
        onTransfer:((Long,Long)->Unit)?=null,
        knownIconSha256:Collection<String> = emptyList()): JSONObject =
        withContext(Dispatchers.IO) {
            requireLegalConsent()
            val known=knownIconSha256.distinct()
            require(known.size<=500 && known.all { it.matches(Regex("[0-9a-f]{64}")) })
            suspend fun fetchOnce(hashes:List<String>):JSONObject =
                CloudNativeTransport.withCatalogProgress(onTransfer) {
                    CatalogEnvelope().use { envelope ->
                        val input=JSONObject().put("knownVersion",knownVersion)
                            .put("catalogKey",envelope.publicKey)
                        if(hashes.isNotEmpty())
                            input.put("knownIconSha256",JSONArray(hashes))
                        envelope.open(extract(CloudNativeTransport.post(
                            CloudOperation.CATALOG,input,session())),"catalog")
                    }
                }
            suspend fun fetch(hashes:List<String>):JSONObject =
                try { fetchOnce(hashes) }
                catch(error:Failure) {
                    if(error.httpStatus!=401)throw error
                    clearSession()
                    fetchOnce(hashes)
                }
            try { fetch(known) }
            catch(error:Failure) {
                if(known.isEmpty() || error.httpStatus !in setOf(400,413))throw error
                fetch(emptyList())
            }
        }

    suspend fun notifications():JSONObject = withContext(Dispatchers.IO) {
        requireLegalConsent()
        authenticatedRead(CloudOperation.NOTIFICATIONS,JSONObject())
    }

    /** Internal revision for comparison plus the short display edition
     * (CAT n) that may be shown. The long revision is never a UI label. */
    data class CatalogWatch(val version:Int,val displayVersion:String?=null)

    suspend fun watchCatalog(knownVersion:Int):CatalogWatch = withContext(Dispatchers.IO) {
        requireLegalConsent()
        require(knownVersion in 0..999999999)
        val reply=authenticatedRead(CloudOperation.WATCH,
            JSONObject().put("knownVersion",knownVersion))
        val version=reply.optInt("catalogVersion",0)
        if(version !in 1..999999999)throw IOException("CLOUD_INVALID_CATALOG_VERSION")
        // A displayVersion equal to (or shaped like) the internal revision
        // is dropped: the card then shows no number, never the revision.
        val display=catalogDisplayVersionOrNull(reply.optString("displayVersion"),version)
        CatalogWatch(version,display)
    }

    /** Only the VPS version number is returned; no provider URLs or decoded files. */
    suspend fun watchCatalogVersion(knownVersion:Int):Int =
        watchCatalog(knownVersion).version

    suspend fun decodeServerVpnProvider(id:String,
        onPhase:suspend (TransferPhase)->Unit = {}): Decoded {
        require(id.matches(Regex("[a-z0-9-]{1,48}")))
        val body=JSONObject().put("id",id).put("consent",true)
        // OpenTunnel variant B: the server generates this device's own SSH
        // account only when it receives the device identity (UUID v3 of
        // ANDROID_ID, exactly as the official OpenTunnel app derives its
        // device_id). Without it the public list is served unchanged, so
        // old servers and old APKs keep working. Never stored or logged.
        if(id=="opentunnel-ssh") openTunnelDeviceId()?.let{body.put("deviceId",it)}
        // CHIDO TUNNEL VIP: send this device's own HWID for CHIDO so
        // the server asks CHIDO with it; if the user bought VIP for
        // that HWID the VIP catalog comes back, otherwise free/guest.
        // Shown labelled in the CHIDO card; never sent for other apps.
        if(id=="chido-tunnel") chidoHwid()?.let{body.put("chidoHwid",it)}
        return decode(CloudOperation.DECODE_SERVER,body,onPhase=onPhase)
    }

    /** HWID generated by SP-DECODE for CHIDO TUNNEL VIP: first 16 hex
     * of SHA-256 over a CHIDO-scoped seed + ANDROID_ID. Stable for this
     * device/app signing, not the raw ANDROID_ID, and only ever sent
     * when downloading the CHIDO catalog. The card shows the same value
     * (see ChidoHwid) so the user buys VIP for exactly this HWID. */
    private fun chidoHwid():String? = ChidoHwid.value(app)

    /** UUID v3 of ANDROID_ID, mirroring the official OpenTunnel device_id.
     * Falls back to the same all-zero seed the official app uses when
     * ANDROID_ID is unavailable. Returns null only if the value cannot be
     * derived or validated; the caller then sends no deviceId. */
    private fun openTunnelDeviceId():String? = runCatching {
        val androidId=android.provider.Settings.Secure.getString(
            app.contentResolver,android.provider.Settings.Secure.ANDROID_ID)
            ?.takeIf{it.isNotBlank()} ?: "000000000000000"
        java.util.UUID.nameUUIDFromBytes(
            androidId.toByteArray(Charsets.UTF_8)).toString()
    }.getOrNull()?.takeIf{
        it.matches(Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))
    }

    suspend fun serverVpnIcon(id:String): JSONObject {
        require(id.matches(Regex("[a-z0-9-]{1,48}")))
        return withContext(Dispatchers.IO) {
            requireLegalConsent()
            suspend fun fetchIcon():JSONObject = CatalogEnvelope().use { envelope ->
                envelope.open(extract(CloudNativeTransport.post(CloudOperation.ICON,
                    JSONObject().put("id",id).put("catalogKey",envelope.publicKey),session())),"icon")
            }
            try { fetchIcon() }
            catch(error:Failure) {
                if(error.httpStatus!=401)throw error
                clearSession()
                fetchIcon()
            }
        }
    }

    /** Voluntary feedback uses the existing V2 HPKE, PoP and action Integrity path.
     * No imported VPN files, decoded JSON, device logs or private keys are sent. */
    suspend fun appAnalysisRequest(operation:Int,payload:JSONObject,
                             attachment:ByteArray?=null):JSONObject {
        if (operation !in setOf(CloudOperation.APP_ANALYSIS_PREFLIGHT,
                CloudOperation.APP_ANALYSIS_START,CloudOperation.APP_ANALYSIS_CHUNK,
                CloudOperation.APP_ANALYSIS_FINISH,CloudOperation.APP_ANALYSIS_STATUS,
                CloudOperation.APP_ANALYSIS_HISTORY))
            throw IOException("APP_ANALYSIS_OPERATION_DENIED")
        requireLegalConsent()
        return withContext(Dispatchers.IO) {
            val bearer=session()
            extract(if(operation==CloudOperation.APP_ANALYSIS_START ||
                       operation==CloudOperation.APP_ANALYSIS_FINISH)
                protectedPost(operation,payload,bearer,attachment)
            else CloudNativeTransport.post(operation,payload,bearer,attachment=attachment))
        }
    }

    /**
     * Op 31: report one server-required ad event. Idempotent on the server,
     * so the persistent outbox may retry safely. The account token rides
     * inside the HPKE envelope like every other decode operation.
     */
    suspend fun reportAdsEvent(token:String,event:String,reason:String?=null) {
        require(token.matches(Regex("[A-Za-z0-9_-]{32,128}")))
        require(event in setOf("displayed","closed","skipped","failed"))
        requireLegalConsent()
        val payload=JSONObject().put("token",token).put("event",event)
        if(reason!=null)payload.put("reason",reason)
        NativeCommerceAuth(app).sessionToken()?.let{payload.put("accountToken",it)}
        withContext(Dispatchers.IO){
            extract(CloudNativeTransport.post(CloudOperation.ADS_REPORT,payload,session()))
        }
    }

    /**
     * Op 31, batched: one request carries every queued ad report in
     * [entries] (events:[{token,event,reason?}]), so a backlog never
     * becomes a burst of single reports that could rate-limit the
     * user. Same idempotency and account-token rules as the single
     * report; the outbox falls back to singles only if a server does
     * not accept the batch shape yet.
     */
    suspend fun reportAdsEvents(entries:List<AdsReportOutbox.Entry>) {
        require(entries.isNotEmpty() && entries.size<=AdsReportOutbox.MAX_BATCH)
        val events=JSONArray()
        for(entry in entries) {
            require(entry.token.matches(Regex("[A-Za-z0-9_-]{32,128}")))
            require(entry.event in setOf("displayed","closed","skipped","failed"))
            val item=JSONObject().put("token",entry.token).put("event",entry.event)
            if(entry.reason!=null)item.put("reason",entry.reason)
            events.put(item)
        }
        requireLegalConsent()
        val payload=JSONObject().put("events",events)
        NativeCommerceAuth(app).sessionToken()?.let{payload.put("accountToken",it)}
        withContext(Dispatchers.IO){
            extract(CloudNativeTransport.post(CloudOperation.ADS_REPORT,payload,session()))
        }
    }

    /**
     * Voluntary catalog report from Servers VPN (op 18 feedback). Only the
     * catalog app slug, one closed reason, an optional short description
     * and versions leave the device: no credentials, decoded content or
     * files. When signed in, the account token rides inside the HPKE
     * envelope so the panel can name the reporter and the server can
     * enforce one report per person and app every 24 hours.
     */
    suspend fun submitCatalogReport(appId:String,reason:String,description:String,
                                    catalogVersion:Int) {
        require(appId.matches(Regex("[a-z0-9][a-z0-9._-]{0,79}")))
        require(reason in setOf("catalog_outdated","catalog_unavailable",
            "catalog_not_downloading","catalog_no_response","catalog_empty_servers",
            "catalog_corrupt_result","catalog_other"))
        require(description.trim().length<=500)
        require(reason!="catalog_other"||description.trim().length>=3)
        require(catalogVersion in 0..999999999)
        requireLegalConsent()
        val payload=JSONObject()
            .put("submissionId",java.util.UUID.randomUUID().toString())
            .put("category","catalog").put("appLink","")
            .put("description",description.trim())
            .put("issues",JSONArray().put(reason))
            .put("appVersion",BuildConfig.SPDECODE_PROTOCOL_VERSION)
            .put("appBuild",BuildConfig.VERSION_CODE)
            .put("catalogAppId",appId).put("catalogVersion",catalogVersion)
        NativeCommerceAuth(app).sessionToken()?.let{payload.put("accountToken",it)}
        withContext(Dispatchers.IO){
            extract(protectedPost(CloudOperation.FEEDBACK,payload,session()))
        }
    }

    /** Explicit user action only: never uploads the source file or a free-text note. */
    suspend fun reportFailure(details:Diagnostic):String {
        requireLegalConsent()
        val data=JSONObject().put("type","report")
            .put("service",details.service).put("format",details.format)
            .put("code",details.code).put("appVersion",BuildConfig.SPDECODE_PROTOCOL_VERSION)
        val response=withContext(Dispatchers.IO){
            extract(CloudNativeTransport.post(CloudOperation.TELEMETRY,data,session()))
        }
        val id=response.optString("reportId")
        if(!id.matches(Regex("[0-9a-f-]{36}")))throw IOException("CLOUD_REPORT_RESPONSE_INVALID")
        return id
    }

    /**
     * Sanitized catalog-download failure report (see
     * CatalogDownloadDiagnostics). Authenticated like every diagnostic;
     * the caller queues it locally first so it survives a broken session.
     */
    suspend fun reportCatalogDownloadError(report:JSONObject) {
        requireLegalConsent()
        require(report.optString("type")=="catalog-download")
        withContext(Dispatchers.IO){
            extract(CloudNativeTransport.post(CloudOperation.TELEMETRY,report,session()))
        }
    }

    /**
     * Detailed sanitized error report (see ErrorDiagnostics). Rides the
     * same authenticated, attested session as every diagnostic; a
     * modified or re-signed build is rejected by requireLegalConsent and
     * by the server session check, so no report data leaves the device.
     */
    suspend fun reportError(report:JSONObject) {
        requireLegalConsent()
        require(report.optString("type")=="error")
        withContext(Dispatchers.IO){
            extract(CloudNativeTransport.post(CloudOperation.TELEMETRY,report,session()))
        }
    }

    /**
     * Batched detailed error reports: one telemetry request carries
     * the whole queue (type "error-batch", reports:[...]) instead of
     * one request per failure. Same sanitized fields and session as
     * [reportError]; ErrorDiagnostics falls back to singles only if a
     * server does not accept the batch shape yet.
     */
    suspend fun reportErrors(reports:JSONArray) {
        requireLegalConsent()
        require(reports.length() in 1..20)
        for(i in 0 until reports.length())
            require(reports.optJSONObject(i)?.optString("type")=="error")
        val payload=JSONObject().put("type","error-batch").put("reports",reports)
        withContext(Dispatchers.IO){
            extract(CloudNativeTransport.post(CloudOperation.TELEMETRY,payload,session()))
        }
    }

    /** Optional count of installations; random ID created only after user opts in. */
    suspend fun registerOptInActivity(installationId:String) {
        requireLegalConsent()
        require(installationId.matches(Regex("[0-9a-f]{32}")))
        val data=JSONObject().put("type","activity")
            .put("installationId",installationId).put("consent",true)
        withContext(Dispatchers.IO){
            extract(CloudNativeTransport.post(CloudOperation.TELEMETRY,data,session()))
        }
    }

}
