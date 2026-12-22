package com.ghostdeveloper.spdecode.cloud

import org.json.JSONArray
import org.json.JSONObject
import java.math.BigDecimal

/**
 * General partial-result policy (Pedro, 2026-12-20): the app no longer
 * blocks honest partial decodes. A partial result is accepted only as a
 * complete, self-consistent document that explicitly declares what is
 * still sealed; anything truncated, mismatched or undeclared stays
 * rejected. No warning, dialog or result-screen notice is shown for an
 * accepted partial: catalog cards carry only the "(Partial)" label.
 *
 * Accepted shape, for every decode operation:
 * - status "success" and isPartial strictly boolean true. A missing
 *   isPartial is never assumed true: [acceptsComplete] treats it as a
 *   complete result unless the document itself proves partial, in
 *   which case the reply is inconsistent and rejected, not relabelled.
 * - Exactly one warning, from the allowlist below, appropriate to the
 *   operation/format/provider.
 * - structuredJson is a non-empty object and rawText is that same JSON
 *   document (deep-equal), within the result size limits.
 * - decryptionStatus, when present, declares complete=false and an
 *   unresolvedFields count greater than zero. The one zero-sealed
 *   exception is the Stark static catalog: its extracted copy is
 *   complete data from a partial origin (not a live download), so it
 *   declares unresolvedFields=0 with an explicit reason and is shown
 *   only with the "(Parcial)" card label, like every partial.
 * - Operation consistency: provider/kind/format in the response match
 *   what was requested (file format, server-VPN provider, text kind,
 *   cloud-import provider).
 * The narrow MKK, HC and Dark Tunnel integrity checks are preserved as
 * sub-validators on top of this general shape.
 */
internal object CloudPartialResultPolicy {
    private const val ENCRYPTED="ENCRYPTED_FIELDS_PENDING"
    private const val SOURCE_FAILURE="PARTIAL_SOURCE_FAILURE"
    private const val HC_UNRESOLVED="HC_UNRESOLVED_FIELDS"
    private val formatPattern=Regex("[\\p{L}\\p{N}._-]{1,64}")
    private val providerPattern=Regex("[a-z0-9-]{1,48}")

    fun allows(operation:Int,payload:JSONObject,response:JSONObject):Boolean {
      return runCatching {
        if(response.optString("status")!="success" ||
            response.opt("isPartial")!=true)return false
        val warnings=response.optJSONArray("warnings")?:return false
        if(warnings.length()!=1)return false
        val warning=warnings.opt(0) as? String ?:return false
        if(warning !in setOf(ENCRYPTED,SOURCE_FAILURE,HC_UNRESOLVED))
            return false
        val report=response.optJSONObject("structuredJson")?:return false
        if(report.length()==0)return false
        val raw=response.opt("rawText") as? String ?:return false
        if(raw.isBlank())return false
        val maximum=com.ghostdeveloper.spdecode.NativeProfileRules.l(
            if(operation==CloudOperation.DECODE_SERVER &&
            payload.optString("id")=="mkk-hyper")12 else 11)
        if(raw.length>maximum || utf8Length(raw,maximum)>maximum)return false
        if(!same(JSONObject(raw),report,0))return false
        if(report.has("decryptionStatus")) {
            val status=report.optJSONObject("decryptionStatus")?:return false
            if(status.opt("complete")!=false)return false
            val unresolved=status.opt("unresolvedFields")
            if(unresolved !is Number || unresolved.toLong()<0L ||
                unresolved.toDouble()!=unresolved.toLong().toDouble())
                return false
            // Zero sealed fields is honest only for the Stark static
            // copy (complete data, partial origin, reason declared).
            // Every other provider must prove sealed fields remain.
            if(unresolved.toLong()==0L &&
                !allowsStarkStaticPartial(operation,payload,response,report,status))
                return false
        }
        consistent(operation,payload,response,warning)
      }.getOrDefault(false)
    }

    /**
     * Complete-result gate. isPartial strictly false, or absent: a
     * missing flag is never read as true. But a reply whose warnings
     * or document declare partial evidence without isPartial=true is
     * inconsistent and stays rejected instead of being shown either
     * as complete or as an assumed partial. A non-boolean flag is
     * likewise rejected.
     */
    fun acceptsComplete(response:JSONObject):Boolean {
      return runCatching {
        if(response.optString("status")!="success")return false
        val flag=response.opt("isPartial")
        if(flag==false)return true
        if(flag!=null)return false
        // Flag absent from here on: only a document with no partial
        // evidence at all may be read as complete.
        if(response.has("warnings")) {
            val warnings=response.optJSONArray("warnings")?:return false
            if(warnings.length()!=0)return false
        }
        val report=response.optJSONObject("structuredJson")
        if(report!=null) {
            if(report.opt("complete")==false)return false
            if(report.has("decryptionStatus")) {
                val status=report.optJSONObject("decryptionStatus")
                    ?:return false
                if(status.opt("complete")==false)return false
            }
        }
        true
      }.getOrDefault(false)
    }

    /**
     * Stark VPN Reloaded static card: the served document is the
     * extracted catalog copy exactly as extracted (entries with their
     * configs, zero sealed fields) plus a decryptionStatus declaring
     * complete=false, unresolvedFields=0 and why the origin is
     * partial (not a live download). Accept only that exact shape for
     * that provider; the card keeps its "(Parcial)" label and no
     * extra warning is shown.
     */
    private fun allowsStarkStaticPartial(operation:Int,payload:JSONObject,
        response:JSONObject,report:JSONObject,status:JSONObject):Boolean {
        if(operation!=CloudOperation.DECODE_SERVER ||
            payload.optString("id")!="stark-vpn-reloaded" ||
            response.optString("kind")!="vpn_catalog" ||
            response.optString("providerId")!="stark-vpn-reloaded")
            return false
        val warnings=response.optJSONArray("warnings")?:return false
        if(warnings.length()!=1 || warnings.opt(0)!=ENCRYPTED)return false
        val reason=status.opt("reason") as? String ?:return false
        if(reason.isBlank() || reason.length>512)return false
        val entries=report.optJSONArray("entries")?:return false
        if(entries.length()==0)return false
        // Declared totals, when present, must agree with the copy:
        // a truncated static document is not the extracted catalog.
        val total=report.opt("entries_total")
        if(total!=null && (total !is Number ||
            total.toDouble()!=entries.length().toDouble()))return false
        val withConfig=report.opt("entries_with_config")
        if(withConfig!=null) {
            if(withConfig !is Number || withConfig.toLong()<0L ||
                withConfig.toLong()>entries.length().toLong() ||
                withConfig.toDouble()!=withConfig.toLong().toDouble())
                return false
            var counted=0L
            for(i in 0 until entries.length()) {
                val entry=entries.optJSONObject(i)?:return false
                if(entry.has("config"))counted++
            }
            if(counted!=withConfig.toLong())return false
        }
        return true
    }

    /** Provider/kind/format must match the operation that was requested. */
    private fun consistent(operation:Int,payload:JSONObject,
        response:JSONObject,warning:String):Boolean {
        val kind=response.opt("kind") as? String
        val format=response.opt("format") as? String
        val providerId=response.opt("providerId") as? String
        // A present-but-non-string discriminator is never consistent.
        if((response.has("kind") && kind==null) ||
            (response.has("format") && format==null) ||
            (response.has("providerId") && providerId==null))return false
        return when(operation) {
            CloudOperation.DECODE_SERVER -> {
                val id=payload.optString("id")
                if(!id.matches(providerPattern) || kind!="vpn_catalog" ||
                    providerId!=id || format!=null)return false
                if(id=="mkk-hyper") warning==SOURCE_FAILURE &&
                    allowsMkkHyperPartial(payload,response)
                else warning==ENCRYPTED
            }
            CloudOperation.IMPORT_CATALOG ->
                kind=="nur_catalog" && format==null && providerId==null &&
                    warning==ENCRYPTED
            CloudOperation.FILE -> {
                val requested=payload.optString("format")
                requested.matches(formatPattern) && format==requested &&
                    (kind==null || kind=="file") && providerId==null &&
                    fileWarning(format,warning,response)
            }
            CloudOperation.TEXT -> {
                if(providerId!=null)return false
                val text=payload.optString("text").trim().lowercase()
                val dark=listOf("dark://","darktunnel://","dt://","dtunnel://")
                    .any { text.startsWith(it) }
                // Dark Tunnel keeps its narrow integrity check.
                if(dark && !CloudDarkTextPartialResult.allows(payload,response))
                    return false
                if(kind=="text") format==null && warning==ENCRYPTED
                // Cloud references pasted as text are fetched and decoded
                // as files by the server (hc/onessh/vextunnel/stp), so a
                // file-shaped reply is consistent for this operation.
                else (kind==null || kind=="file") &&
                    format!=null && format.matches(formatPattern) &&
                    fileWarning(format,warning,response)
            }
            CloudOperation.IMPORT_HTTP_CUSTOM ->
                format=="hc" && (kind==null || kind=="file") &&
                    providerId==null &&
                    fileWarning(format,warning,response)
            CloudOperation.IMPORT_CLOUD -> {
                val provider=payload.optString("provider")
                // Known import providers decode one fixed file format;
                // the provider-less form is the HTTP Injector import.
                val expected=when(provider) {
                    "hexcustom"->"hexcm"
                    "tunneltweak"->"tut"
                    "ehi",""->"ehi"
                    else->null
                }
                if(expected!=null) {
                    format==expected && (kind==null || kind=="file") &&
                        providerId==null &&
                        fileWarning(format,warning,response)
                }else{
                    provider.matches(providerPattern) &&
                        (providerId==null || providerId==provider) &&
                        (kind==null || kind=="file" || kind=="text") &&
                        (format==null || format.matches(formatPattern)) &&
                        (if(format!=null)fileWarning(format,warning,response)
                         else warning==ENCRYPTED)
                }
            }
            else -> false
        }
    }

    /** HC partials keep their narrow integrity check; every other file
     * format reports sealed fields with the generic warning. */
    private fun fileWarning(format:String?,warning:String,
        response:JSONObject):Boolean =
        if(format=="hc") warning==HC_UNRESOLVED &&
            CloudHcPartialResult.allows(response)
        else warning==ENCRYPTED

    /**
     * MKK aggregates four independent sources. A partial RESPONSE can
     * carry explicit source failures; permit only this documented shape:
     * four named sources, at least one ok and one error, counts agreeing.
     */
    private fun allowsMkkHyperPartial(
        payload:JSONObject,response:JSONObject
    ):Boolean {
        if(payload.optString("id")!="mkk-hyper" ||
            response.optString("kind")!="vpn_catalog" ||
            response.optString("providerId")!="mkk-hyper")return false
        val report=response.optJSONObject("structuredJson")?:return false
        if(report.optString("provider")!="mkk-hyper" ||
            report.optBoolean("complete",true) ||
            report.optInt("sourceCount",-1)!=4)return false
        val sources=report.optJSONArray("sources")?:return false
        val expected=listOf("servers","static","subscriptions","legacy-subscriptions")
        if(sources.length()!=expected.size)return false
        var succeeded=0
        var failed=0
        for(i in expected.indices){
            val source=sources.optJSONObject(i)?:return false
            if(source.optString("name")!=expected[i])return false
            when(source.optString("status")){
                "ok"->succeeded++
                "error"->failed++
                else->return false
            }
        }
        return succeeded>0 && failed>0 && succeeded==report.optInt("successfulSources",-1)
    }

    /** UTF-8 byte length, stopping as soon as [limit] is exceeded. */
    private fun utf8Length(value:String,limit:Int):Int {
        var bytes=0
        for(ch in value) {
            bytes+=when {
                ch.code<0x80->1
                ch.code<0x800->2
                ch.isSurrogate()->2 // each half of a pair; 4 per code point
                else->3
            }
            if(bytes>limit)return bytes
        }
        return bytes
    }

    private fun same(a:Any?,b:Any?,depth:Int):Boolean {
        if(depth>com.ghostdeveloper.spdecode.NativeProfileRules.l(13))return false
        return when {
            a is JSONObject && b is JSONObject -> a.length()==b.length() &&
                a.keys().asSequence().all { b.has(it) && same(a.opt(it),b.opt(it),depth+1) }
            a is JSONArray && b is JSONArray -> a.length()==b.length() &&
                (0 until a.length()).all { same(a.opt(it),b.opt(it),depth+1) }
            a is Number && b is Number ->
                runCatching {
                    BigDecimal(a.toString()).compareTo(BigDecimal(b.toString()))==0
                }.getOrDefault(false)
            else -> a==b
        }
    }
}
