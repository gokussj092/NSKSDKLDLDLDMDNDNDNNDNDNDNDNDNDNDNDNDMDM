package com.ghostdeveloper.spdecode.cloud

import org.junit.Assert.*
import org.junit.Test

/** No live Firestore call: verify that Android routes a valid Hex Custom key
 * to the approved cloud broker without first requiring a provider picker. */
class CloudOnlineReferenceTest {
    @Test fun automaticHexCustomDetection() {
        val found=CloudOnlineReference.resolve("HexCustom-AbCd1234Ef","auto",emptyList())
        assertNotNull(found)
        assertEquals("hexcustom",found!!.provider)
        assertEquals("hexcm",found.suffix)
        assertEquals("hex-custom-cloud.hexcm",found.filename)
    }

    @Test fun detectTunneltweakCloudUuidAndExplicitReference() {
        val id="00000000-0000-4000-8000-000000000001"
        for(input in listOf(id,"tunneltweak://"+id,"TUNNELTWEAK://"+id.uppercase())) {
            val result=CloudOnlineReference.resolve(input,"auto",emptyList())
            assertNotNull(result)
            assertEquals("tunneltweak",result!!.provider)
            assertEquals(id,result.reference)
            assertEquals("tut",result.suffix)
            assertEquals("tunneltweak-cloud.tut",result.filename)
        }
        val explicit=CloudOnlineReference.resolve(id,"tunneltweak",emptyList())
        assertEquals("tunneltweak",explicit!!.provider)
        assertTrue(CloudOnlineReference.options(emptyList()).any{
            it.id=="tunneltweak" && it.name=="Tunneltweak Cloud"
        })
    }

    @Test fun malformedAndUnknownCloudUuidsDoNotSelectOtherProviders() {
        val id="00000000-0000-4000-8000-000000000001"
        for(input in listOf(id.dropLast(1),id+"?next=http://127.0.0.1",
            "https://tunneltweak.com/api/cloudconfig/"+id,
            "tunneltweak://../"+id,"tunneltweak://"+id+"/secret",
            "00000000-0000-0000-0000-00000000000g")) {
            assertNull(CloudOnlineReference.resolve(input,"auto",emptyList()))
        }
        assertNull(CloudOnlineReference.resolve(id,"ehi",emptyList()))
        assertNull(CloudOnlineReference.resolve(id,"hc",emptyList()))
    }

    @Test fun automaticOneSshCloudDetection() {
        for(input in listOf(
            "https://cloud.onessh.net/c/AbCd1234",
            "onessh-cloud://cloud.onessh.net/AbCd1234",
            "onessh://cloud/AbCd1234",
            "onessh-cloud://AbCd1234",
        )) {
            val found=CloudOnlineReference.resolve(input,"auto",emptyList())
            assertNotNull(input,found)
            assertEquals("onessh",found!!.provider)
            assertEquals("onessh",found.suffix)
            assertEquals("onessh-cloud.onessh",found.filename)
        }
        val explicit=CloudOnlineReference.resolve(
            "https://cloud.onessh.net/c/AbCd1234","onessh",emptyList())
        assertEquals("onessh",explicit!!.provider)
        assertTrue(CloudOnlineReference.options(emptyList()).any{
            it.id=="onessh" && it.name=="OneSSH Cloud"
        })
        // A bare code is ambiguous with HTTP Injector Cloud: never claimed.
        assertNull(CloudOnlineReference.resolve("AbCd1234","onessh",emptyList()))
        assertNull(CloudOnlineReference.resolve(
            "https://cloud.onessh.net.evil.example/c/AbCd1234","auto",emptyList()))
    }

    @Test fun automaticSshTunnelCloudDetection() {
        val token="A".repeat(43);val key="B".repeat(43)
        val host=listOf(118,112,110,46,112,108,97,121,115,109,97,114,116,121,46,117,107)
            .joinToString(""){it.toChar().toString()}
        for(input in listOf(
            "https://"+host+"/c/"+token+"#"+key,
            "sshtunnel-cloud://"+token+"#"+key,
        )) {
            val found=CloudOnlineReference.resolve(input,"auto",emptyList())
            assertNotNull(input,found)
            assertEquals("sshtunnel",found!!.provider)
            assertEquals("sshtun",found.suffix)
            assertEquals("ssh-tunnel-cloud.sshtun",found.filename)
        }
        assertTrue(CloudOnlineReference.options(emptyList()).any{
            it.id=="sshtunnel" && it.name=="SSH Tunnel Cloud"
        })
        // Missing fragment key or wrong token length never claims.
        assertNull(CloudOnlineReference.resolve(
            "https://"+host+"/c/"+token,"auto",emptyList()))
        assertNull(CloudOnlineReference.resolve(
            "sshtunnel-cloud://"+token.dropLast(1)+"#"+key,"auto",emptyList()))
        assertNull(CloudOnlineReference.resolve(
            "https://"+host+".evil.example/c/"+token+"#"+key,"auto",emptyList()))
    }

    @Test fun malformedHexCustomIdsDoNotCallTheServer() {
        assertNull(CloudOnlineReference.resolve("HexCustom-AbCd1234E","auto",emptyList()))
        assertNull(CloudOnlineReference.resolve("HexCustom-AbCd1234Ef!","auto",emptyList()))
        assertNull(CloudOnlineReference.resolve("hexcustom-AbCd1234Ef","auto",emptyList()))
    }
}
