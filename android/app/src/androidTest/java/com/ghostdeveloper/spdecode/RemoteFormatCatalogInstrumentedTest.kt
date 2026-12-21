package com.ghostdeveloper.spdecode

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.ghostdeveloper.spdecode.cloud.CloudDecodeClient
import com.ghostdeveloper.spdecode.cloud.ServerVpnCatalogRepository
import com.ghostdeveloper.spdecode.parity.AndroidDecoderCatalog
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** No live network, production keys or file credentials needed. */
@RunWith(AndroidJUnit4::class)
class RemoteFormatCatalogInstrumentedTest {
    private val context get()=InstrumentationRegistry.getInstrumentation().targetContext
    private fun repository()=ServerVpnCatalogRepository(context,CloudDecodeClient(context))

    private fun fixture():JSONObject {
        fun record(suffix:String,name:String):JSONObject=JSONObject()
            .put("suffix",suffix).put("name",name).put("kind","file")
            .put("offlineSupported",true).put("cloudSupported",true)
            .put("credentialFields",JSONArray())
        return JSONObject().put("formatsSchemaVersion",1).put("formatCount",2)
            .put("formatDetection",JSONObject()
                .put("rule","longest-filename-suffix").put("caseInsensitive",true)
                .put("separator","."))
            .put("formats",JSONArray()
                .put(record("sksrv.png","PNG format"))
                .put(record("npvs","NPV Tunnel")))
    }

    @Test fun compoundExtensionsAreDetectedWithoutExecutingNativeDecoders() {
        val values=repository().validateFormats(fixture())
        assertEquals(2,values.size)
        assertEquals("sksrv.png",AndroidDecoderCatalog.detect("PROFILE.SKSRV.PNG",values)?.suffix)
        assertEquals("npvs",AndroidDecoderCatalog.detect("config.NPVS",values)?.suffix)
        assertNull(AndroidDecoderCatalog.detect("unknown.xyz",values))
        assertFalse(values[0].hasNativeDecoder)
        assertTrue(values[0].cloudSupported)
    }

    @Test fun invalidOrExecutableMetadataIsRejected() {
        val repo=repository()
        val invalid=fixture()
        invalid.getJSONArray("formats").getJSONObject(0).put("script","unsafe.py")
        assertThrows(IllegalArgumentException::class.java) { repo.validateFormats(invalid) }
        val duplicate=fixture()
        duplicate.getJSONArray("formats").getJSONObject(1).put("suffix","sksrv.png")
        assertThrows(IllegalArgumentException::class.java) { repo.validateFormats(duplicate) }
        val wrong=fixture().put("formatCount",9)
        assertThrows(IllegalArgumentException::class.java) { repo.validateFormats(wrong) }
    }

    @Test fun legacyLocalInventoryHasNoPythonExecutionRoutes() {
        assertFalse(context.assets.list("")?.contains("decoder_catalog.json")==true)
        val embedded=com.ghostdeveloper.spdecode.parity.Q7.readText(context)
        val document=JSONObject(embedded)
        assertEquals(4,document.getInt("schemaVersion"))
        assertEquals(239,document.getJSONArray("entries").length())
        assertFalse(embedded.contains("decoders/Python/"))
        assertFalse(embedded.contains("\"script\""))
    }

    @Test fun textPrefixesWithDoubleColonAndUnderscoreAreAccepted() {
        // CAT 160: MKCONFIG::, XTUN:: and SIBOVPN_SV1/2/3:: broke catalog
        // downloads on shipped APKs; the widened validator must accept them
        // (server re-registers them only once this APK is widespread).
        fun entry(prefix:String,suffix:String)=JSONObject()
            .put("prefix",prefix).put("name",suffix).put("suffix",suffix)
            .put("kind","text")
        val prefixes=listOf(
            "MKCONFIG::" to "mkconfig","XTUN::" to "xtun",
            "SIBOVPN_SV3::" to "sibovpn","SIBOVPN_SV2::" to "sibovpn",
            "SIBOVPN_SV1::" to "sibovpn","vendor_name:" to "vendor",
            "darktunnel://" to "dark","1FTNL:" to "1ftunnel")
        val record=JSONObject().put("textSchemaVersion",1)
            .put("textCount",prefixes.size)
            .put("textFormats",JSONArray().apply {
                prefixes.forEach { put(entry(it.first,it.second)) } })
        val routes=repository().validateTextFormats(record)
        assertEquals(prefixes.map { it.first },routes.map { it.prefix })
        for(bad in listOf("evil:::","_evil:","../evil:","https://evil.example/",
                          "scheme://../secrets","evil name:")) {
            val invalid=JSONObject().put("textSchemaVersion",1).put("textCount",1)
                .put("textFormats",JSONArray().put(entry(bad,"evil")))
            assertThrows(bad,IllegalArgumentException::class.java) {
                repository().validateTextFormats(invalid) }
        }
    }
}
