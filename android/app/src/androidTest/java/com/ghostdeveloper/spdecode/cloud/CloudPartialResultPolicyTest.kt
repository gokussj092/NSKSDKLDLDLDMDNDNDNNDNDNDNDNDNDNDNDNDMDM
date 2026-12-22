package com.ghostdeveloper.spdecode.cloud

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** General honest-partial policy: accepted only as a complete,
 * self-consistent document declaring its sealed fields, with the
 * MKK/HC/Dark integrity sub-validators preserved. No UI notice is
 * attached to an accepted partial. */
class CloudPartialResultPolicyTest {
    private fun document():JSONObject = JSONObject()
        .put("provider","mm-tunnel")
        .put("servers",JSONArray().put(JSONObject().put("name","synthetic")))
        .put("decryptionStatus",JSONObject()
            .put("complete",false).put("unresolvedFields",38))
    private fun response(document:JSONObject=document()):JSONObject =
        JSONObject().put("status","success").put("kind","vpn_catalog")
            .put("providerId","mm-tunnel").put("isPartial",true)
            .put("warnings",JSONArray().put("ENCRYPTED_FIELDS_PENDING"))
            .put("structuredJson",document)
            .put("rawText",document.toString(2))
    private fun serverPayload(id:String="mm-tunnel")=
        JSONObject().put("id",id).put("consent",true)

    @Test fun acceptsServerVpnPartial() {
        assertTrue(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload(),response()))
        // No decryptionStatus at all (e.g. a configs-only catalog) is
        // still an explicitly declared partial.
        val bare=JSONObject().put("configs",JSONArray()
            .put(JSONObject().put("name","synthetic")))
        val docnet=response(bare).put("providerId","docnet-vpn")
        assertTrue(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload("docnet-vpn"),docnet))
        // Numeric spellings of the same document stay deep-equal.
        val numeric=response().put("rawText",
            response().getString("rawText").replace("38","38.0"))
        assertTrue(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload(),numeric))
    }

    @Test fun acceptsFileTextAndImportPartials() {
        val file=response().apply {
            remove("kind");remove("providerId");put("format","kvpn") }
        assertTrue(CloudPartialResultPolicy.allows(CloudOperation.FILE,
            JSONObject().put("format","kvpn"),file))
        val text=response().apply {
            put("kind","text");remove("providerId") }
        assertTrue(CloudPartialResultPolicy.allows(CloudOperation.TEXT,
            JSONObject().put("text","synthetic://payload"),text))
        // A cloud reference pasted as text is decoded as a file upstream.
        val reference=response().apply {
            remove("kind");remove("providerId");put("format","onessh") }
        assertTrue(CloudPartialResultPolicy.allows(CloudOperation.TEXT,
            JSONObject().put("text","https://cloud.onessh.net/c/synthetic"),
            reference))
        val hex=response().apply {
            remove("kind");remove("providerId");put("format","hexcm") }
        assertTrue(CloudPartialResultPolicy.allows(CloudOperation.IMPORT_CLOUD,
            JSONObject().put("provider","hexcustom"),hex))
        val nur=response().apply {
            put("kind","nur_catalog");remove("providerId") }
        assertTrue(CloudPartialResultPolicy.allows(
            CloudOperation.IMPORT_CATALOG,JSONObject().put("consent",true),nur))
    }

    @Test fun acceptsMkkHcAndDarkThroughSubValidators() {
        val sources=JSONArray()
        for((name,status) in listOf("servers" to "ok","static" to "ok",
                "subscriptions" to "error","legacy-subscriptions" to "ok"))
            sources.put(JSONObject().put("name",name).put("status",status))
        val mkkDocument=JSONObject().put("provider","mkk-hyper")
            .put("complete",false).put("sourceCount",4)
            .put("successfulSources",3).put("sources",sources)
        val mkk=response(mkkDocument).put("providerId","mkk-hyper")
            .put("warnings",JSONArray().put("PARTIAL_SOURCE_FAILURE"))
        assertTrue(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload("mkk-hyper"),mkk))
        // All sources ok cannot be declared partial.
        val lying=JSONObject(mkk.toString())
        lying.getJSONObject("structuredJson").getJSONArray("sources")
            .getJSONObject(2).put("status","ok")
        lying.getJSONObject("structuredJson").put("successfulSources",4)
        lying.put("rawText",lying.getJSONObject("structuredJson").toString())
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload("mkk-hyper"),lying))

        val config=JSONObject()
        for(i in 0 until 31)config.put("field$i","synthetic")
        config.put("psiphon","0123456789abcdef0123456789abcdef")
        val hcDocument=JSONObject().put("Config",config)
            .put("Protections",JSONObject())
            .put("Metadata",JSONObject()
                .put("envelope",JSONObject().put("verCfg",57))
                .put("config",JSONObject().put("verApp",564)))
            .put("UnresolvedFields",JSONArray().put(JSONObject()
                .put("index",17).put("field","psiphon")
                .put("status","encrypted_unresolved")))
        val hc=response(hcDocument).apply {
            remove("kind");remove("providerId");put("format","hc")
            put("warnings",JSONArray().put("HC_UNRESOLVED_FIELDS")) }
        assertTrue(CloudPartialResultPolicy.allows(CloudOperation.FILE,
            JSONObject().put("format","hc"),hc))
        assertTrue(CloudPartialResultPolicy.allows(
            CloudOperation.IMPORT_HTTP_CUSTOM,
            JSONObject().put("reference","synthetic"),hc))
        // The HC warning never validates another format.
        val wrongFormat=JSONObject(hc.toString()).put("format","kvpn")
        assertFalse(CloudPartialResultPolicy.allows(CloudOperation.FILE,
            JSONObject().put("format","kvpn"),wrongFormat))

        val darkDocument=JSONObject()
            .put("app",JSONObject().put("package","net.darktunnel.app"))
            .put("decryptionStatus",JSONObject()
                .put("complete",false).put("unresolvedFields",1))
        val dark=response(darkDocument).apply {
            put("kind","text");remove("providerId") }
        assertTrue(CloudPartialResultPolicy.allows(CloudOperation.TEXT,
            JSONObject().put("text","darktunnel://c3ludGhldGlj"),dark))
        val notDark=JSONObject(dark.toString())
        notDark.getJSONObject("structuredJson").getJSONObject("app")
            .put("package","com.example.other")
        notDark.put("rawText",
            notDark.getJSONObject("structuredJson").toString())
        assertFalse(CloudPartialResultPolicy.allows(CloudOperation.TEXT,
            JSONObject().put("text","darktunnel://c3ludGhldGlj"),notDark))
    }

    @Test fun rejectsInconsistentPartials() {
        val edits=listOf<(JSONObject)->Unit>(
            { it.put("status","error") },
            { it.put("isPartial",false) },
            { it.put("isPartial","true") },
            { it.remove("isPartial") },
            { it.put("warnings",JSONArray()) },
            { it.put("warnings",JSONArray()
                .put("ENCRYPTED_FIELDS_PENDING").put("ENCRYPTED_FIELDS_PENDING")) },
            { it.put("warnings",JSONArray().put("SOMETHING_ELSE")) },
            { it.put("warnings",JSONArray().put("PARTIAL_SOURCE_FAILURE")) },
            { it.put("warnings",JSONArray().put("HC_UNRESOLVED_FIELDS")) },
            { it.remove("structuredJson") },
            { it.put("structuredJson",JSONArray()) },
            { it.put("structuredJson",JSONObject()) },
            { it.put("rawText","{}") },
            { it.put("rawText","not json") },
            { it.put("rawText",it.getString("rawText").dropLast(10)) },
            { it.getJSONObject("structuredJson")
                .getJSONObject("decryptionStatus").put("complete",true)
              it.put("rawText",it.getJSONObject("structuredJson").toString()) },
            { it.getJSONObject("structuredJson")
                .getJSONObject("decryptionStatus").put("unresolvedFields",0)
              it.put("rawText",it.getJSONObject("structuredJson").toString()) },
            { it.getJSONObject("structuredJson")
                .getJSONObject("decryptionStatus").remove("unresolvedFields")
              it.put("rawText",it.getJSONObject("structuredJson").toString()) },
            { it.getJSONObject("structuredJson")
                .put("decryptionStatus","incomplete")
              it.put("rawText",it.getJSONObject("structuredJson").toString()) },
            { it.put("providerId","other-vpn") },
            { it.put("kind","text") },
            { it.put("format","kvpn") },
            { it.remove("kind") },
        )
        for(edit in edits) {
            val result=response();edit(result)
            assertFalse(CloudPartialResultPolicy.allows(
                CloudOperation.DECODE_SERVER,serverPayload(),result))
        }
        // Requested identity must match the response identity.
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload("gtk-vpn"),response()))
        val file=response().apply {
            remove("kind");remove("providerId");put("format","kvpn") }
        assertFalse(CloudPartialResultPolicy.allows(CloudOperation.FILE,
            JSONObject().put("format","xtun"),file))
        // Operations that never decode a result never accept a partial.
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.CATALOG,serverPayload(),response()))
    }

    @Test fun rejectsOversizedPartial() {
        val big=JSONObject().put("blob","x".repeat(4*1024*1024))
            .put("decryptionStatus",JSONObject()
                .put("complete",false).put("unresolvedFields",1))
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload(),response(big)))
    }

    @Test fun acceptsStarkStaticPartialWithCompleteData() {
        // Extracted catalog copy: complete data, partial origin.
        // Zero sealed fields, explicit reason, totals agreeing.
        val entries=JSONArray()
            .put(JSONObject().put("name","a").put("config",JSONObject()))
            .put(JSONObject().put("name","b").put("config",JSONObject()))
            .put(JSONObject().put("name","c"))
        val document=JSONObject().put("catalog_version","25.0")
            .put("entries_total",3).put("entries_with_config",2)
            .put("entries",entries)
            .put("decryptionStatus",JSONObject()
                .put("complete",false).put("unresolvedFields",0)
                .put("reason","Copia extraida; no es descarga en vivo."))
        val stark=response(document).put("providerId","stark-vpn-reloaded")
        assertTrue(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,
            serverPayload("stark-vpn-reloaded"),stark))
        // Zero sealed without the declared reason is not honest.
        val noReason=JSONObject(stark.toString())
        noReason.getJSONObject("structuredJson")
            .getJSONObject("decryptionStatus").remove("reason")
        noReason.put("rawText",
            noReason.getJSONObject("structuredJson").toString())
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,
            serverPayload("stark-vpn-reloaded"),noReason))
        // The zero-sealed exception belongs to Stark only.
        val other=response(document).put("providerId","mm-tunnel")
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload(),other))
        // A truncated copy (totals disagreeing) stays rejected.
        val truncated=JSONObject(stark.toString())
        truncated.getJSONObject("structuredJson").put("entries_total",210)
        truncated.put("rawText",
            truncated.getJSONObject("structuredJson").toString())
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,
            serverPayload("stark-vpn-reloaded"),truncated))
    }

    @Test fun missingIsPartialIsNeverAssumedTrue() {
        val complete=JSONObject().put("status","success")
            .put("rawText","{}")
        assertTrue(CloudPartialResultPolicy.acceptsComplete(complete))
        assertTrue(CloudPartialResultPolicy.acceptsComplete(
            JSONObject(complete.toString()).put("isPartial",false)))
        // Partial evidence without the flag: inconsistent, rejected
        // as complete and never relabelled as an assumed partial.
        val warned=JSONObject(complete.toString())
            .put("warnings",JSONArray().put("ENCRYPTED_FIELDS_PENDING"))
        assertFalse(CloudPartialResultPolicy.acceptsComplete(warned))
        assertFalse(CloudPartialResultPolicy.allows(
            CloudOperation.DECODE_SERVER,serverPayload(),
            response().apply { remove("isPartial") }))
        val sealedDoc=JSONObject(complete.toString())
            .put("structuredJson",document())
        assertFalse(CloudPartialResultPolicy.acceptsComplete(sealedDoc))
        // An explicit false is trusted as declared, document or not.
        assertTrue(CloudPartialResultPolicy.acceptsComplete(
            JSONObject(sealedDoc.toString()).put("isPartial",false)))
        // A non-boolean flag is never a complete result.
        assertFalse(CloudPartialResultPolicy.acceptsComplete(
            JSONObject(complete.toString()).put("isPartial","false")))
        assertFalse(CloudPartialResultPolicy.acceptsComplete(
            JSONObject(complete.toString()).put("isPartial",true)))
    }
}
