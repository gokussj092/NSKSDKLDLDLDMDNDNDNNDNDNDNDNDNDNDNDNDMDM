package com.ghostdeveloper.spdecode

/** Profile input checks, entitlement projection, validation limits and
 * commercial route resolution are C++/JNI, registered dynamically under
 * opaque names (a/b/c/l/r) in libp7x2.so; no name-based JNI symbols exist.
 * Kotlin only passes opaque operation/limit codes; host, paths, header
 * names/values and caps never appear as clear text in the DEX. The
 * server remains the security authority for every request. */
object NativeProfileRules {
    init { System.loadLibrary("p7x2") }
    private external fun a(value:String):Boolean
    private external fun b(value:String):Boolean
    private external fun c(accountId:String,expiryMillis:Long,nowMillis:Long):Boolean
    /** Validation limit by opaque code; -1 (unknown) fails closed. */
    external fun l(code:Int):Int
    /** op: opaque route code, m: 0=GET 1=POST 2=PATCH, arg: validated suffix.
     * Returns url, origin, header name/value pairs and numeric limits. */
    external fun r(op:Int,m:Int,arg:String):Array<String>

    fun validUsername(value:String):Boolean = a(value)
    fun validDisplayName(value:String):Boolean = b(value)
    fun validServerEntitlement(accountId:String,expiryMillis:Long,nowMillis:Long):Boolean =
        c(accountId,expiryMillis,nowMillis)
}
