package com.ghostdeveloper.spdecode.cloud

import android.content.Context
import com.ghostdeveloper.spdecode.R
import java.io.IOException

/**
 * Friendly, localized classification of Cloud failures.
 * Never include URLs, routes, request bodies, provider secrets, exception
 * messages or stack traces in user-visible text.
 */
internal object CloudUserErrors {
    /** Distinct localized text per failure code; internal for tests. */
    internal fun resourceId(cause:Throwable,format:String?):Int {
        if(cause is CloudDecodeClient.Failure) {
            return when(cause.code) {
                "NPVS_PROTECTION_UNSUPPORTED" -> R.string.cloud_failure_npvs_unsupported
                // Same user-facing device/key compatibility notice as recipient protection.
                // This is UX grouping, not a claim of identical cryptographic schemes.
                "NPVS_APPKEY_AUTH_FAILED" -> R.string.cloud_failure_private_key
                "PRIVATE_KEY_REQUIRED" -> R.string.cloud_failure_private_key
                "RECIPIENT_MISMATCH" -> R.string.cloud_failure_recipient
                "PASSWORD_REQUIRED" -> R.string.cloud_failure_password
                "HWID_REQUIRED" -> R.string.cloud_failure_hwid
                "HWID_PASSWORD_REQUIRED" -> R.string.cloud_failure_both
                "AUTH_FAILED" -> R.string.cloud_failure_credentials
                "INVALID_CREDENTIALS" -> R.string.cloud_failure_credentials
                "LEGAL_CONSENT_REQUIRED","USER_CONSENT_REQUIRED" -> R.string.cloud_failure_consent
                "INTEGRITY_REJECTED","PLAY_POLICY_REJECTED","ATTESTATION_REJECTED" -> R.string.cloud_failure_integrity
                "INTEGRITY_UNAVAILABLE" -> R.string.cloud_failure_integrity
                "UNAUTHORIZED","EXPIRED_CHALLENGE" -> R.string.cloud_failure_session
                "RATE_LIMITED" -> R.string.cloud_failure_rate
                "AD_REQUIRED" -> R.string.cloud_failure_ad_required
                "INPUT_TOO_LARGE","OUTPUT_TOO_LARGE","REMOTE_TOO_LARGE" -> R.string.cloud_failure_large
                "INVALID_INPUT","INVALID_BASE64","INVALID_REQUEST","INVALID_REFERENCE" -> R.string.cloud_failure_invalid
                "UNSUPPORTED_FORMAT" -> R.string.cloud_failure_unsupported
                // Explicit unknown export versions are distinct from unsupported
                // extensions and from incorrect credentials.
                "UNSUPPORTED_VERSION","UNSUPPORTED_VARIANT","UNSUPPORTED_METHOD",
                "UNSUPPORTED_CONFIG_VERSION" ->
                    R.string.unsupported_variant_message
                // A registered file may use an unrecognized exporter revision.
                // The existing localized text also warns that the file may be
                // damaged; it never asserts that the version is definitely wrong.
                "DECODE_FAILED" -> if(format!=null)
                    R.string.unsupported_variant_message else R.string.cloud_failure_decode
                "REMOTE_DECODER_FAILED","OUTPUT_INVALID","OUTPUT_INVALID_UTF8" ->
                    R.string.cloud_failure_decode
                "ENGINE_TIMEOUT" -> R.string.cloud_failure_timeout
                "SERVICE_MAINTENANCE" -> R.string.cloud_failure_maintenance
                "REMOTE_CONFIG_UNAVAILABLE" -> R.string.cloud_failure_config_unavailable
                // Each unavailable state keeps its own text: the user
                // must be able to tell a busy engine, an unconfigured
                // option, a silent provider and a disabled decoder
                // apart instead of one generic "service disabled".
                "ENGINE_UNAVAILABLE" -> R.string.cloud_failure_engine_unavailable
                "REMOTE_NOT_CONFIGURED" -> R.string.cloud_failure_remote_not_configured
                "REMOTE_PROVIDER_UNAVAILABLE" -> R.string.cloud_failure_remote_provider_unavailable
                "SERVICE_UNAVAILABLE" -> R.string.cloud_failure_unavailable
                "SERVICE_BUSY","PROVIDER_BUSY","STORE_BUSY" ->
                    R.string.cloud_failure_service_busy
                "SERVICE_DISABLED","PROVIDER_DISABLED","FORMAT_DISABLED",
                "DECODER_DISABLED" -> R.string.cloud_failure_disabled
                "MAINTENANCE_LOCKED" -> R.string.cloud_failure_maintenance
                "INTERNAL_ERROR" -> R.string.cloud_failure_internal
                "BAD_GATEWAY" -> R.string.cloud_failure_bad_gateway
                "GATEWAY_TIMEOUT","REQUEST_TIMEOUT" -> R.string.cloud_failure_timeout
                "FORBIDDEN" -> R.string.cloud_failure_forbidden
                "NOT_FOUND" -> R.string.cloud_failure_not_found
                "CONFLICT" -> R.string.cloud_failure_conflict
                "ENCRYPTED_TRANSPORT_REQUIRED" -> R.string.cloud_failure_tls
                "REMOTE_INTEGRITY_FAILED","REMOTE_RESPONSE_INVALID","REMOTE_NETWORK_DENIED" ->
                    R.string.cloud_failure_remote
                else -> when(cause.httpStatus) {
                    400,422 -> R.string.cloud_failure_invalid
                    401 -> R.string.cloud_failure_session
                    403 -> R.string.cloud_failure_forbidden
                    404 -> R.string.cloud_failure_not_found
                    408,504 -> R.string.cloud_failure_timeout
                    409 -> R.string.cloud_failure_conflict
                    413 -> R.string.cloud_failure_large
                    429 -> R.string.cloud_failure_rate
                    500 -> R.string.cloud_failure_internal
                    502 -> R.string.cloud_failure_bad_gateway
                    503 -> R.string.cloud_failure_unavailable
                    else -> R.string.cloud_failure_general
                }
            }
        }
        if(cause is IOException) return when(cause.message) {
            "CLOUD_INTEGRITY_UNAVAILABLE" -> R.string.cloud_failure_integrity
            "CLOUD_INVALID_NONCE","CLOUD_INVALID_SESSION" -> R.string.cloud_failure_session
            "CLOUD_NATIVE_REQUEST_REJECTED","CLOUD_INVALID_INPUT","CLOUD_INVALID_FORMAT",
            "CLOUD_CREDENTIALS_NOT_ALLOWED" -> R.string.cloud_failure_invalid
            "CLOUD_NATIVE_RESPONSE_TOO_LARGE","CLOUD_RESULT_TOO_LARGE" -> R.string.cloud_failure_large
            "CLOUD_PARTIAL_RESULT_REJECTED","CLOUD_MISSING_RESULT","CLOUD_EMPTY_RESULT" ->
                R.string.cloud_failure_partial
            "CLOUD_NATIVE_TLS_REQUIRED","CLOUD_NATIVE_URL_REJECTED" -> R.string.cloud_failure_tls
            "CLOUD_NATIVE_NETWORK_UNAVAILABLE","CLOUD_NATIVE_CONNECT_FAILED",
            "CLOUD_NATIVE_UPLOAD_FAILED","CLOUD_NATIVE_READ_FAILED",
            "CLOUD_NATIVE_RESPONSE_UNAVAILABLE","CLOUD_NATIVE_EMPTY_RESPONSE" ->
                R.string.cloud_failure_network
            "CLOUD_INVALID_JSON","CLOUD_INVALID_HTTP_ENVELOPE","CLOUD_INVALID_HTTP_STATUS" ->
                R.string.cloud_failure_remote
            else -> R.string.cloud_failure_general
        }
        return R.string.cloud_failure_general
    }

    /** HTTP Injector Cloud reports typed service errors; avoid a generic file alert. */
    fun httpInjectorMessage(context:Context,cause:Throwable):String {
        val code=(cause as? CloudDecodeClient.Failure)?.code ?: return message(context,cause)
        val id=when(code) {
            "INVALID_REFERENCE","INVALID_BASE64","INVALID_INPUT" ->
                R.string.cloud_http_injector_invalid
            "REMOTE_NOT_CONFIGURED" -> R.string.cloud_http_injector_not_configured
            "REMOTE_CONFIG_UNAVAILABLE" -> R.string.cloud_failure_config_unavailable
            "REMOTE_INTEGRITY_FAILED","INTEGRITY_REJECTED" ->
                R.string.cloud_http_injector_integrity_error
            "REMOTE_DECODER_FAILED","DECODE_FAILED","OUTPUT_INVALID","OUTPUT_INVALID_UTF8" ->
                R.string.cloud_http_injector_decoder_error
            "REMOTE_PROVIDER_UNAVAILABLE","REMOTE_NETWORK_DENIED" ->
                R.string.cloud_http_injector_network_error
            "REMOTE_RESPONSE_INVALID" -> R.string.cloud_http_injector_server_error
            else -> return message(context,cause)
        }
        return context.getString(id)
    }

    fun isInformational(cause:Throwable,format:String?=null,
                        passwordSubmitted:Boolean=false,
                        hwidSubmitted:Boolean=false):Boolean {
        val code=(cause as? CloudDecodeClient.Failure)?.code?:return false
        return CloudCredentialPolicy.incorrectPassword(code,
                passwordSubmitted || (cause as? CloudDecodeClient.Failure)?.passwordSubmitted==true,
                hwidSubmitted || (cause as? CloudDecodeClient.Failure)?.hwidSubmitted==true) ||
            CloudCredentialPolicy.npvsProtectionNotice(code,format) ||
            code in setOf("REMOTE_CONFIG_UNAVAILABLE","UNSUPPORTED_VERSION","UNSUPPORTED_VARIANT","UNSUPPORTED_METHOD",
                "UNSUPPORTED_CONFIG_VERSION") ||
            (format!=null && code=="DECODE_FAILED")
    }

    fun message(context:Context,cause:Throwable,format:String?=null,
                passwordSubmitted:Boolean=false,hwidSubmitted:Boolean=false):String {
        val disconnected=cause is IOException &&
            cause !is CloudDecodeClient.Failure &&
            cause.message=="CLOUD_NATIVE_NETWORK_UNAVAILABLE"
        val failureCode=(cause as? CloudDecodeClient.Failure)?.code
        val incorrect=failureCode!=null && CloudCredentialPolicy.incorrectPassword(
            failureCode,passwordSubmitted || (cause as? CloudDecodeClient.Failure)?.passwordSubmitted==true,
            hwidSubmitted || (cause as? CloudDecodeClient.Failure)?.hwidSubmitted==true)
        val id=when {
            incorrect -> R.string.cloud_failure_password_incorrect
            disconnected -> R.string.cloud_failure_offline
            else -> resourceId(cause,format)
        }
        val text=context.getString(id)
        // Expected credential/compatibility notices contain exactly the
        // localized guidance (no error/report UI).
        if(isInformational(cause,format,passwordSubmitted,hwidSubmitted))return text
        // During release operation, a bounded enum + HTTP status is essential
        // to distinguish malformed HPKE/admission from invalid provider data.
        // It contains no reference, auth token, URL, key material, or config.
        val safe=(cause as? CloudDecodeClient.Failure)
        if(safe!=null && safe.httpStatus in 400..599 &&
            safe.code.matches(Regex("[A-Z][A-Z0-9_]{2,49}")) &&
            (safe.httpStatus>=500 || safe.code in setOf(
                "INVALID_REQUEST","INVALID_INPUT","INVALID_BASE64","INVALID_REFERENCE",
                "ENCRYPTED_TRANSPORT_REQUIRED","RATE_LIMITED")))
            return "$text\n${safe.code} / HTTP ${safe.httpStatus}"
        return text
    }
}
