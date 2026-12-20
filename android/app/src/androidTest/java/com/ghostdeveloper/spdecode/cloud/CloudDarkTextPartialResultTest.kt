package com.ghostdeveloper.spdecode.cloud

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Dark Tunnel VLESS split-blob text opens partially (sealed
 * EncryptedConfig tail). The app must accept only that narrow shape,
 * mirroring the gateway contract, and keep rejecting other partials. */
class CloudDarkTextPartialResultTest {
    private fun document():JSONObject = JSONObject()
        .put("app",JSONObject().put("package","net.darktunnel.app"))
        .put("variant","vless-split-blob")
        .put("decryptionStatus",JSONObject()
            .put("complete",false).put("unresolvedFields",1)
            .put("sealedFields",JSONArray()
                .put("inner.sections.V2RayConfig.EncryptedConfig")))
    private fun response():JSONObject {
        val structured=document()
        return JSONObject().put("status","success").put("kind","text")
            .put("isPartial",true)
            .put("warnings",JSONArray().put("ENCRYPTED_FIELDS_PENDING"))
            .put("structuredJson",structured)
            .put("rawText",structured.toString(2))
    }
    private fun payload(text:String)=JSONObject().put("text",text)

    @Test fun acceptsNarrowDarkPartial() {
        for(scheme in listOf("dark://","darktunnel://","dt://","dtunnel://",
                "DarkTunnel://"))
            assertTrue(CloudDarkTextPartialResult.allows(
                payload(scheme+"c3ludGhldGlj"),response()))
    }

    @Test fun rejectsOtherPartialShapes() {
        assertFalse(CloudDarkTextPartialResult.allows(
            payload("tls://c3ludGhldGlj"),response()))
        val edits=listOf<(JSONObject)->Unit>(
            { it.put("warnings",JSONArray()) },
            { it.getJSONObject("structuredJson")
                .getJSONObject("decryptionStatus").put("complete",true) },
            { it.getJSONObject("structuredJson")
                .getJSONObject("decryptionStatus").put("unresolvedFields",0) },
            { it.getJSONObject("structuredJson").getJSONObject("app")
                .put("package","com.example.other") },
            { it.put("kind","file") },
            { it.put("isPartial",false) },
            { it.put("rawText",it.getString("rawText").dropLast(10)) },
        )
        for(edit in edits) {
            val result=response();edit(result)
            assertFalse(CloudDarkTextPartialResult.allows(
                payload("darktunnel://c3ludGhldGlj"),result))
        }
    }
}
