package com.ghostdeveloper.spdecode.cloud

/**
 * The only catalog number a user may ever see is the short display edition
 * (CAT 170). The internal sync revision (a long number such as 216083341)
 * is a comparison value, never a UI label.
 *
 * Every source of a display version is untrusted for display purposes: the
 * watch reply, a catalog record stored by an older build/server (which may
 * have persisted the internal revision in the displayVersion field), a
 * cached pending-version hint and the transfer worker output. A value is
 * therefore accepted only when it is a plausible short edition: 1-4 digits
 * (CAT editions grow one per delivery and are far below 10000) and not
 * equal to the internal revision it arrived with. Anything else becomes
 * null, and the UI then shows no number at all instead of a wrong one.
 */
internal fun catalogDisplayVersionOrNull(
    raw: String?,
    internalVersion: Int? = null,
): String? {
    val value = raw?.trim() ?: return null
    if (!value.matches(Regex("[1-9][0-9]{0,3}"))) return null
    if (internalVersion != null && value.toIntOrNull() == internalVersion) return null
    return value
}
