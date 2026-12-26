package com.ghostdeveloper.spdecode.cloud

import android.content.Context
import android.provider.Settings
import java.security.MessageDigest

/** HWID that SP-DECODE generates for CHIDO TUNNEL VIP only.
 * Derived deterministically from ANDROID_ID with a CHIDO-scoped seed,
 * so it is stable on this device, is not the raw ANDROID_ID, and is
 * shown labelled in the CHIDO card for the user to buy VIP against.
 * Sent only when downloading the CHIDO catalog. */
object ChidoHwid {
    fun value(context: Context): String? = runCatching {
        val androidId = Settings.Secure.getString(
            context.contentResolver, Settings.Secure.ANDROID_ID)
            ?.takeIf { it.isNotBlank() } ?: return null
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("spdecode-chido-tunnel-vip:$androidId"
                .toByteArray(Charsets.UTF_8))
        digest.joinToString("") { "%02x".format(it) }.take(16)
    }.getOrNull()?.takeIf { it.matches(Regex("[0-9a-f]{16}")) }
}
