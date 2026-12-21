package com.ghostdeveloper.spdecode.parity

import android.content.Context
import com.ghostdeveloper.spdecode.Q3
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Bundled decoder catalog reader. The catalog JSON is encrypted at build
 * time (AES-256-GCM, per-build random key split into two shares in the
 * generated Q7k) and packaged only as the opaque asset below, in both
 * Cloud (APK/AAB) and legacy builds; it is decrypted in memory only and
 * the caller validates the document exactly as before.
 *
 * SECURITY LIMIT: the unwrap key travels inside the APK, so a determined
 * analyst can reconstruct it. This prevents plaintext extraction by
 * unzipping, it is not absolute confidentiality.
 */
internal object Q7 {
    private const val ASSET = "a7c1.bin"
    private const val MAX_BYTES = 4 * 1024 * 1024
    private val magic = byteArrayOf(0x53, 0x50, 0x56, 0x31) // SPV1

    fun readText(context: Context): String {
        val blob = context.assets.open(ASSET).use { stream ->
            val bytes = stream.readBytes()
            require(bytes.size <= MAX_BYTES + 32) { "Catalog asset exceeds size cap" }
            bytes
        }
        return decrypt(blob).toString(Charsets.UTF_8)
    }

    /** Accessible by Android instrumentation to reject tampered blobs. */
    internal fun decrypt(blob: ByteArray): ByteArray {
        require(blob.size in 33..(MAX_BYTES + 32)) { "Bad catalog asset size" }
        require(blob.copyOfRange(0, 4).contentEquals(magic)) { "Bad catalog asset version" }
        val nonce = blob.copyOfRange(4, 16)
        val key = Q7k.material()
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(Q3.d(41,9,252,210,181,154,112,86,104,18,161,149,173,140,120,74,38,6,239).toByteArray(Charsets.UTF_8))
            cipher.doFinal(blob, 16, blob.size - 16)
        } catch (_: GeneralSecurityException) {
            throw SecurityException("Catalog asset authentication failed")
        } finally {
            key.fill(0)
        }
    }
}
