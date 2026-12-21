package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

/** Fixed vendor hosting references only; never interpreted as network
 * destinations locally. Hosts are encoded (Q3) so they are not plain
 * DEX literals; runtime values are unchanged. */
internal object HttpCustomCloudReference {
    val prefixes get() = setOf(Q3.d(50,13,236,199,165,207,59,28,49,29,255,218,170,155,124,69,100,4,250,193,180,132,106,72,45,7,227,177,221,178,145,52),
        Q3.d(50,13,236,199,165,207,59,28,62,24,254,196,224,157,96,74,51,26,229,198,180,145,125,13,55,10,175))
    fun matches(raw:String):Boolean {
        val value=raw.trim()
        return prefixes.any { prefix ->
            val rest=value.removePrefix(prefix)
            rest!=value && rest.matches(Regex("[A-Za-z0-9_-]{1,64}")) &&
                (prefix.length<32 || rest.length==6)
        }
    }
}
