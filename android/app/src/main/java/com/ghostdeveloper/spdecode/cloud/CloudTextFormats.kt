package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

import com.ghostdeveloper.spdecode.TextProtocolDecoder

/** Versioned public Cloud metadata, never executable routes or decryption keys. */
data class CloudTextRoute(
    val prefix:String,val name:String,val suffix:String,val kind:String
)

/**
 * OneSSH cloud references, explicit forms only. The https form cannot be
 * advertised through the catalog online references (shipped APK validators
 * reject unknown entries and discard the whole catalog, CAT 118), so from
 * 1.1.41 the app recognizes the fixed vendor host directly. A bare code is
 * never claimed: it is ambiguous with HTTP Injector Cloud. Same shape the
 * server validates in c35-provider (parseOneSshReference).
 */
internal object OneSshCloudReference {
    private val pattern:Regex get() {
        val host=Regex.escape(Q3.d(57,21,247,194,178,219,123,93,55,2,227,199,224,131,105,95))
        return Regex(
            "^(?:https://"+host+"/c/|onessh-cloud://"+host+"/|" +
                "onessh://cloud/|onessh-cloud://)[A-Za-z0-9]{6,32}/?$",
            RegexOption.IGNORE_CASE)
    }
    fun matches(raw:String):Boolean=pattern.matches(raw.trim())
}

/**
 * SSH Tunnel (PlaySmarty) one-time cloud link, explicit forms only:
 * https://<vendor>/c/<token43>#<key43> and sshtunnel-cloud://<token43>#<key43>.
 * The https form cannot be advertised through the catalog online
 * references (shipped APK validators reject unknown entries, CAT 118),
 * so the app recognizes the fixed vendor host directly, same as
 * OneSSH. Same shape the server validates in c35-provider
 * (parseSshTunnelReference); the fragment key never leaves the
 * authenticated server request.
 */
internal object SshTunnelCloudReference {
    private val pattern:Regex get() {
        val host=listOf(118,112,110,46,112,108,97,121,115,109,97,114,116,121,46,117,107)
            .joinToString(""){it.toChar().toString()}
        return Regex(
            "^(?:https://"+Regex.escape(host)+"/c/|sshtunnel-cloud://)" +
                "[A-Za-z0-9_-]{43}#[A-Za-z0-9_-]{43}$",
            RegexOption.IGNORE_CASE)
    }
    fun matches(raw:String):Boolean=pattern.matches(raw.trim())
}

/** Explicit Cloud schemes: no format guessing or cross-decoder fallbacks. */
internal object CloudTextFormats {
    private const val MNR_ALPHABET="¹²³⁴⁵⁶⁷⁸⁹⁰·,‽:'′"
    fun identify(raw:String,routes:List<CloudTextRoute> = emptyList()):TextProtocolDecoder.Input? {
        val value=raw.trim()
        // Built-in fixed-host recognizer (see OneSshCloudReference): checked
        // before the catalog routes because the https form is deliberately
        // not published in the catalog.
        if(OneSshCloudReference.matches(value))
            return TextProtocolDecoder.Input("cloud:onessh","OneSSH Cloud","onessh",value)
        if(SshTunnelCloudReference.matches(value))
            return TextProtocolDecoder.Input("cloud:sshtun","SSH Tunnel Cloud","sshtun",value)
        // Longest prefix first: e.g. npvt-vless:// before npvt://.
        // The worker independently checks whether a method is really supported.
        val remote=routes.asSequence()
            .filter { !(it.kind=="cloud" && it.suffix=="hc") && value.length>it.prefix.length &&
                value.startsWith(it.prefix,ignoreCase=true) }
            .maxByOrNull { it.prefix.length }
        if(remote!=null && value.length<=TextProtocolDecoder.MAX_CHARS)
            return TextProtocolDecoder.Input("cloud:"+remote.suffix,
                remote.name,remote.suffix,value)
        // Once a verified Cloud inventory is installed it is authoritative.
        // Never accept a legacy hardcoded scheme that the server did not publish.
        // The fallback below is for old VPS snapshots without text metadata.
        if(routes.isNotEmpty())return null
        if(value.length !in 6..TextProtocolDecoder.MAX_CHARS)return null
        return when {
            Regex("^mnrtunneludp://[A-Za-z0-9]{10}$").matches(value) ||
                (value.length>=64 && value.length%2==0 && value.all { it in MNR_ALPHABET }) ->
                TextProtocolDecoder.Input("mnr-tunnel-plus","MNR TUNNEL PLUS","stp",value)
            listOf("npvt://","npvt-ssh://","npvt-vless://","npvt-vmess://","npv://")
                .any { value.startsWith(it,ignoreCase=true) && value.length>it.length } ->
                TextProtocolDecoder.Input("npv-tunnel","NPV Tunnel","npvs",value)
            listOf("1FTnl.","1FT1.","1ftunnel://1FTnl/","1ftunnel://1FT1/")
                .any { value.startsWith(it) && value.length>it.length } ->
                TextProtocolDecoder.Input("oneftunnel","1FTunnel","1ftnl",value)
            // Only full vendor-prefixed exports; Cloud performs all decoding.
            value.length>"mytunnelproxy://".length &&
                value.startsWith("mytunnelproxy://",ignoreCase=true) ->
                TextProtocolDecoder.Input("mytunnelproxy","My Tunnel Proxy","mtp",value)
            value.length>"actunnelvpn://".length &&
                value.startsWith("actunnelvpn://",ignoreCase=true) ->
                TextProtocolDecoder.Input("actunnelvpn","AC TUNNEL VPN","actun",value)
            value.startsWith("ua://",ignoreCase=true) ->
                TextProtocolDecoder.Input("ua","Ultra Custom","ua",value)
            value.startsWith("mkk://",ignoreCase=true) ->
                TextProtocolDecoder.Input("mkk","MKK Hyper VPN","mkk",value)
            value.startsWith("vpn://",ignoreCase=true) ->
                TextProtocolDecoder.Input("vpn","DTunnel Mod","vpn",value)
            else -> null
        }
    }
}
