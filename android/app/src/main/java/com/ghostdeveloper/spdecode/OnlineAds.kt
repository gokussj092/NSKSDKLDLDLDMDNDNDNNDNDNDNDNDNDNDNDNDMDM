package com.ghostdeveloper.spdecode

import android.app.Activity
import android.content.Context
import androidx.compose.runtime.Composable

/**
 * Server ads directive from a successful decode response
 * (ads:{required,token,expiresAt,reason}). Null directive = server policy
 * off / old server / catalog: legacy local pacing decides. A present
 * directive is authoritative: required=false never shows, required=true
 * shows (server already applied grace/pacing/cap/premium) and the token is
 * reported back over op 31.
 */
internal data class AdsDirective(
    val required:Boolean,
    val token:String?=null,
    val expiresAt:String?=null,
    val reason:String?=null,
)

/** Pure directive decision, unit-tested without the ad SDK. */
internal object AdsDirectivePolicy {
    enum class Action { LEGACY, SKIP, SHOW, SKIP_PREMIUM }
    fun action(directive:AdsDirective?,shouldHideAds:Boolean):Action=when {
        directive==null -> Action.LEGACY
        !directive.required -> Action.SKIP
        directive.token==null -> Action.LEGACY // server bug: local pacing
        shouldHideAds -> Action.SKIP_PREMIUM
        else -> Action.SHOW
    }
}

/** Cloud-only ad API; ordinary and Offline builds have no ad SDK. */
internal interface OnlineAds {
    fun initialize(activity:Activity)
    fun onSavedResult(activity:Activity,operationId:String,saved:Boolean,
        directive:AdsDirective?=null)
    /** Restore a deferred ad attempt when the app regains focus after file picking. */
    fun onWindowFocusChanged(activity:Activity,hasFocus:Boolean) {}
    /** Anchored embedded banner above the bottom navigation; empty when
     * consent/premium/no-fill does not permit showing it. */
    @Composable fun Banner() {}
    /** Embedded banner inside a scrolling list. [slot] is the stable
     * position of the ad in the list (0 = first ad); the host retains the
     * loaded ad per slot so scrolling away and back never restarts it. */
    @Composable fun InlineBanner(slot:Int) {}
    /** Start loading the first [count] inline slots ahead of scroll. */
    fun preloadInlineBanners(count:Int) {}
    fun showPrivacyOptions(activity:Activity)
    fun stop()
}

internal object OnlineAdsFactory {
    fun create(context:Context):OnlineAds?=try {
        val type=Class.forName("com.ghostdeveloper.spdecode.ads.AdMobAdsHost")
        val constructor=type.getDeclaredConstructor(Context::class.java)
        constructor.isAccessible=true
        constructor.newInstance(context.applicationContext) as? OnlineAds
    }catch(_:ReflectiveOperationException){null}
     catch(_:LinkageError){null}
}
