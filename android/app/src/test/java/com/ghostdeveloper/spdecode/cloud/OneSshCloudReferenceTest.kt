package com.ghostdeveloper.spdecode.cloud

import org.junit.Assert.*
import org.junit.Test

/** Explicit OneSSH cloud forms only; a bare code is ambiguous with HTTP
 * Injector Cloud and must never be claimed. */
class OneSshCloudReferenceTest {
    @Test fun explicitFormsMatch() {
        for(input in listOf(
            "https://cloud.onessh.net/c/AbCd1234",
            "https://cloud.onessh.net/c/AbCd1234/",
            "onessh-cloud://cloud.onessh.net/AbCd1234",
            "onessh://cloud/AbCd1234",
            "onessh-cloud://AbCd1234",
        )) assertTrue(input,OneSshCloudReference.matches(input))
    }

    @Test fun bareAndForeignFormsDoNotMatch() {
        for(input in listOf(
            "AbCd1234",
            "https://cloud.onessh.net/c/Ab1",
            "https://cloud.onessh.net/c/AbCd1234?d=HWID",
            "https://evil.example/c/AbCd1234",
            "https://cloud.onessh.net.evil.example/c/AbCd1234",
            "onessh://AbCd1234",
        )) assertFalse(input,OneSshCloudReference.matches(input))
    }
}
