package com.ghostdeveloper.spdecode

/**
 * Reversible string encoding for persisted namespaces and fixed vendor
 * references, so they are not plain literals in the DEX. This is
 * obfuscation only: values are unchanged at runtime (existing Keystore
 * aliases, preference files and work names keep working) and anyone
 * running the app can recover them. Never store a real secret here.
 */
internal object Q3 {
    fun d(vararg v: Int): String {
        val out = ByteArray(v.size)
        for (i in v.indices) out[i] = (v[i] xor ((0x5A + i * 31) and 255)).toByte()
        return out.toString(Charsets.UTF_8)
    }
}
