package com.ghostdeveloper.spdecode.cloud

import org.json.JSONArray
import org.json.JSONObject

/**
 * Dark Tunnel text (2026-12-19): the VLESS split-blob variant only
 * opens partially (sealed EncryptedConfig tail), exactly as the bot
 * delivers it and as the gateway now accepts it
 * (cloud/web/lib/dark-text-partial.mjs). The published app rejected
 * every partial result except MKK/HC, so the server fix alone still
 * showed "incomplete or invalid". Permit only this narrow shape:
 * dark scheme text, net.darktunnel.app document with incomplete
 * decryptionStatus, matching rawText JSON and the single
 * encrypted-fields warning. Every other partial stays rejected.
 */
internal object CloudDarkTextPartialResult {
    fun allows(payload:JSONObject,response:JSONObject):Boolean {
      return runCatching {
        val text=payload.optString("text").trim().lowercase()
        if(listOf("dark://","darktunnel://","dt://","dtunnel://").none {
                text.startsWith(it) })return false
        if(response.optString("kind")!="text" ||
            response.opt("isPartial")!=true)return false
        val warnings=response.optJSONArray("warnings")?:return false
        if(warnings.length()!=1 ||
            warnings.optString(0)!="ENCRYPTED_FIELDS_PENDING")return false
        val report=response.optJSONObject("structuredJson")?:return false
        if(report.optJSONObject("app")?.optString("package")!="net.darktunnel.app")
            return false
        val status=report.optJSONObject("decryptionStatus")?:return false
        if(status.opt("complete")!=false)return false
        val unresolved=status.opt("unresolvedFields")
        if(unresolved !is Number || unresolved.toLong()<=0L ||
            unresolved.toDouble()!=unresolved.toLong().toDouble())return false
        same(JSONObject(response.getString("rawText")),report)
      }.getOrDefault(false)
    }

    private fun same(a:Any?,b:Any?):Boolean = when {
        a is JSONObject && b is JSONObject -> a.length()==b.length() &&
            a.keys().asSequence().all { b.has(it) && same(a.opt(it),b.opt(it)) }
        a is JSONArray && b is JSONArray -> a.length()==b.length() &&
            (0 until a.length()).all { same(a.opt(it),b.opt(it)) }
        a is Number && b is Number -> a.toDouble()==b.toDouble()
        else -> a==b
    }
}
