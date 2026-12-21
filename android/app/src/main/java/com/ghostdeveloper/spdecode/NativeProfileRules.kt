package com.ghostdeveloper.spdecode

/** Profile input checks and commercial route resolution are C++/JNI.
 * Kotlin only passes opaque operation codes; host, paths and header
 * names/values never appear as clear text in the DEX. The server remains
 * the security authority for every request. */
object NativeProfileRules {
    init { System.loadLibrary("spdecode_profile") }
    external fun validUsername(value:String):Boolean
    external fun validDisplayName(value:String):Boolean
    /** op: opaque route code, m: 0=GET 1=POST 2=PATCH, arg: validated suffix.
     * Returns url, origin, header name/value pairs and numeric limits. */
    external fun r(op:Int,m:Int,arg:String):Array<String>
}
