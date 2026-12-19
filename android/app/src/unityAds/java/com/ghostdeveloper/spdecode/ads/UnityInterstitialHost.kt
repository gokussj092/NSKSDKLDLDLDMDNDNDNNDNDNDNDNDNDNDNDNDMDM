package com.ghostdeveloper.spdecode.ads

import android.app.Activity
import android.content.Context
import android.os.SystemClock
import android.util.Log
import android.widget.Toast
import com.ghostdeveloper.spdecode.BuildConfig
import com.ghostdeveloper.spdecode.OnlineAds
import com.ghostdeveloper.spdecode.AdsDirective
import com.ghostdeveloper.spdecode.AdsDirectivePolicy
import com.ghostdeveloper.spdecode.cloud.AdsReportOutbox
import com.ghostdeveloper.spdecode.cloud.CloudDecodeClient
import com.ghostdeveloper.spdecode.CommerceSession
import com.ghostdeveloper.spdecode.NativeCommerceAuth
import com.google.android.ump.ConsentInformation
import com.google.android.ump.ConsentRequestParameters
import com.google.android.ump.UserMessagingPlatform
import com.google.android.gms.ads.AdListener
import com.google.android.gms.ads.AdRequest
import com.google.android.gms.ads.AdSize
import com.google.android.gms.ads.AdView
import com.google.android.gms.ads.LoadAdError
import com.google.android.gms.ads.MobileAds
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.unity3d.mediation.*
import com.unity3d.mediation.interstitial.LevelPlayInterstitialAd
import com.unity3d.mediation.interstitial.LevelPlayInterstitialAdListener
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Online-only UMP consent and Unity LevelPlay host.
 * No file, decoded data, email, account identifier or API key enters the SDK.
 */
internal class UnityInterstitialHost(context:Context):OnlineAds {
    private val appContext=context.applicationContext
    private val reportOutbox by lazy{AdsReportOutbox(appContext)}
    private val reportFlushing=AtomicBoolean(false)
    /** Token of the server-required ad currently on screen, if any. */
    private var pendingToken:String?=null

    /** Queue one op-31 report persistently, then try to flush the outbox. */
    private fun report(token:String?,event:String,reason:String?=null){
        if(token==null)return
        reportOutbox.enqueue(token,event,reason)
        flushReports()
    }
    private fun flushReports(){
        if(!reportFlushing.compareAndSet(false,true))return
        CoroutineScope(Dispatchers.IO).launch{
            try{
                val client=CloudDecodeClient(appContext)
                reportOutbox.flush{entry->
                    client.reportAdsEvent(entry.token,entry.event,entry.reason)
                }
            }catch(_:Exception){/* entries stay queued */}
            finally{reportFlushing.set(false)}
        }
    }
    private val nativeAuth by lazy{NativeCommerceAuth(context.applicationContext)}
    private fun adsSuppressed():Boolean=CommerceSession.shouldHideAds ||
        (nativeAuth.sessionToken()!=null && !CommerceSession.entitlementChecked)
    data class Consent(val cmpCompleted:Boolean,val advertisingAllowed:Boolean,
        val gdprConsent:Boolean,val doNotSell:Boolean,val childDirected:Boolean)
    private val preferences=context.applicationContext.getSharedPreferences("online_ad_frequency",Context.MODE_PRIVATE)
    private var ad:LevelPlayInterstitialAd?=null
    private var enabled=false
    private var pending:(()->Unit)?=null
    private var shown=false
    private val consumed=mutableSetOf<String>()
    private var consentRequested=false
    private val bannerReady=mutableStateOf(false)
    private var mobileAdsInit=false
    private var stopped=false
    private var loading=false
    private var retryAfterElapsed=0L
    private var lastLoadRequestedElapsed=Long.MIN_VALUE
    private val qaEveryFile=BuildConfig.SPDECODE_ADS_EVERY_FILE_QA
    private var lastAdErrorCode:Int?=null
    private val entitlementRevalidating=AtomicBoolean(false)
    private data class DeferredAdAttempt(
        val operationId:String,
        val success:Boolean,
        val createdElapsed:Long,
        val token:String?=null,
    )
    private var deferredAttempt:DeferredAdAttempt?=null
    private var deferredActivity:WeakReference<Activity>?=null

    /** QA only: let the file picker/overlays release focus before showing. */
    private fun deferAd(activity:Activity,operationId:String,success:Boolean,reason:String,
        token:String?=null){
        deferredAttempt?.token?.takeIf{it!=token}?.let{report(it,"skipped","not_ready")}
        deferredAttempt=DeferredAdAttempt(operationId,success,SystemClock.elapsedRealtime(),token)
        deferredActivity=WeakReference(activity)
        Log.i(LOG_TAG,"ad_deferred_$reason")
        showQaFeedback(activity,if(reason=="window_focus") "esperando foco" else "cargando anuncio")
    }
    private fun clearDeferred(){
        deferredAttempt=null
        deferredActivity=null
    }
    override fun onWindowFocusChanged(activity:Activity,hasFocus:Boolean){
        if((!qaEveryFile&&deferredAttempt?.token==null)||!hasFocus||stopped)return
        // A short posting delay lets Android finish the picker-to-Activity transition.
        activity.window.decorView.postDelayed({flushDeferred(activity)},150L)
    }
    private fun flushDeferred(activity:Activity){
        val attempt=deferredAttempt?:return
        if(attempt.token!=null&&CommerceSession.shouldHideAds){
            report(attempt.token,"skipped","premium_local");clearDeferred();return}
        if(attempt.token==null&&adsSuppressed()){clearDeferred();return}
        if(!qaEveryFile&&attempt.token==null)return
        if(deferredActivity?.get()!==activity)return
        if(stopped||activity.isFinishing||activity.isDestroyed||
            SystemClock.elapsedRealtime()-attempt.createdElapsed>DEFERRED_AD_TTL_MS){
            Log.i(LOG_TAG,"ad_deferred_expired")
            // A required ad that never became showable is low fill, not a
            // user miss: report it so the server does not count it.
            report(attempt.token,"skipped","not_ready")
            clearDeferred()
            return
        }
        if(!activity.hasWindowFocus())return
        if(!enabled||!consentInformation.canRequestAds()){
            Log.i(LOG_TAG,"ad_deferred_not_permitted")
            report(attempt.token,"skipped","consent")
            clearDeferred()
            showQaFeedback(activity,"LevelPlay o UMP no disponible")
            return
        }
        requestLoadWhenReady()
        if(ad?.isAdReady()!=true){
            Log.i(LOG_TAG,"ad_deferred_waiting_for_load")
            if(!loading&&lastAdErrorCode!=null)
                showQaFeedback(activity,"sin anuncio, error ${lastAdErrorCode}")
            else showQaFeedback(activity,"cargando anuncio")
            return
        }
        clearDeferred()
        Log.i(LOG_TAG,"ad_deferred_ready")
        showOrContinue(activity,attempt.operationId,attempt.success,partial=false,
            killSwitchEnabled=consentInformation.canRequestAds(),onContinue={},
            serverToken=attempt.token)
    }
    private fun showQaFeedback(activity:Activity,detail:String){
        if(!qaEveryFile||activity.isFinishing||activity.isDestroyed)return
        if(BuildConfig.DEBUG) Toast.makeText(activity.applicationContext,"Anuncios QA: $detail",Toast.LENGTH_SHORT).show()
    }
    private companion object {
        const val LOG_TAG="SPDECODE_ADS"
        const val MAX_DAILY_ADS=12
        const val MIN_INTERVAL_MS=240_000L
        const val LOAD_RETRY_MS=45_000L
        const val LOAD_COOLDOWN_MS=60_000L
        const val DEFERRED_AD_TTL_MS=30_000L
    }
    private fun requestLoadWhenReady(){
        if(adsSuppressed())return
        val item=ad ?: return
        val now=SystemClock.elapsedRealtime()
        // Throttle network ad *loads*, not user-visible decode/catalog results.
        // No timer or automatic polling: next eligible result/close requests a load.
        if(stopped||!enabled||loading||item.isAdReady()||
            now<retryAfterElapsed||
            (lastLoadRequestedElapsed!=Long.MIN_VALUE &&
                now-lastLoadRequestedElapsed<LOAD_COOLDOWN_MS))return
        loading=true
        lastLoadRequestedElapsed=now
        try{
            Log.i(LOG_TAG,"load_requested")
            item.loadAd()
        }catch(_:RuntimeException){
            loading=false
            retryAfterElapsed=SystemClock.elapsedRealtime()+LOAD_RETRY_MS
            Log.w(LOG_TAG,"load_exception_retry_later")
        }
    }
    private val consentInformation=UserMessagingPlatform.getConsentInformation(context.applicationContext)

    override fun initialize(activity:Activity) {
        if(stopped||!BuildConfig.SPDECODE_UNITY_ADS_ENABLED)return
        if(adsSuppressed()){
            // Saved session not verified yet (account() race at onResume):
            // revalidate now and initialize from its completion instead of
            // staying dark until the next resume/decode. Premium vigente
            // stays suppressed because adsSuppressed() remains true.
            revalidateEntitlement(activity)
            return
        }
        if(consentRequested){
            // Consent was requested while suppressed/unready: re-dispatch
            // the permitted initialization (MobileAds + banner + LevelPlay)
            // now that suppression cleared, instead of returning forever.
            if(!enabled)initializeIfPermitted(activity)
            return
        }
        consentRequested=true
        val params=ConsentRequestParameters.Builder().build()
        try {
            Log.i(LOG_TAG,"ump_update_requested")
            consentInformation.requestConsentInfoUpdate(activity,params,{
                Log.i(LOG_TAG,"ump_updated")
                // Consent from a previous session may already permit requests.
                initializeIfPermitted(activity)
                UserMessagingPlatform.loadAndShowConsentFormIfRequired(activity) { error ->
                    if(error!=null)Log.w(LOG_TAG,"ump_form_error")
                    // Consent still not ready after the form: allow a retry
                    // on the next real decode instead of staying dark.
                    if(!consentInformation.canRequestAds())consentRequested=false
                    initializeIfPermitted(activity)
                }
            },{
                Log.w(LOG_TAG,"ump_update_error")
                if(!consentInformation.canRequestAds())consentRequested=false
                initializeIfPermitted(activity) // Prior-session status, if still valid.
            })
        }catch(_:RuntimeException){
            Log.w(LOG_TAG,"ump_exception")
            consentRequested=false // retry initialization on a later decode
        }
    }

    private fun initializeIfPermitted(activity:Activity) {
        if(adsSuppressed())return
        if(stopped||activity.isFinishing||activity.isDestroyed)return
        if(enabled&&mobileAdsInit)return
        if(!consentInformation.canRequestAds()){
            Log.i(LOG_TAG,"consent_not_ready")
            return
        }
        if(!mobileAdsInit && BuildConfig.SPDECODE_ADMOB_BANNER_ID.isNotEmpty()){
            mobileAdsInit=true
            try{
                MobileAds.initialize(appContext){
                    Log.i(LOG_TAG,"admob_init_ok")
                    bannerReady.value=true
                }
            }catch(_:RuntimeException){
                mobileAdsInit=false
                Log.w(LOG_TAG,"admob_init_exception")
            }
        }
        initializeAfterConsent(activity,BuildConfig.SPDECODE_UNITY_APP_KEY,
            BuildConfig.SPDECODE_UNITY_INTERSTITIAL_ID,
            Consent(cmpCompleted=true,advertisingAllowed=true,
                gdprConsent=consentInformation.consentStatus==ConsentInformation.ConsentStatus.OBTAINED,
                doNotSell=true,childDirected=false))
    }

    /** Anchored adaptive AdMob banner, embedded above the bottom
     * navigation. Hidden for premium, before UMP consent, without a
     * configured banner unit, or on no-fill (no empty black strip). */
    @Composable
    override fun Banner() {
        val unitId=BuildConfig.SPDECODE_ADMOB_BANNER_ID
        if(unitId.isEmpty()||!bannerReady.value||adsSuppressed()||
            !consentInformation.canRequestAds())return
        val context=LocalContext.current
        val widthDp=LocalConfiguration.current.screenWidthDp
        var loaded by remember{mutableStateOf(false)}
        var failed by remember{mutableStateOf(false)}
        var attempt by remember{mutableIntStateOf(0)}
        val adSize=remember(widthDp){
            AdSize.getCurrentOrientationAnchoredAdaptiveBannerAdSize(context,widthDp)
        }
        val adView=remember(context,unitId,adSize){AdView(context)}
        DisposableEffect(adView){onDispose{adView.destroy()}}
        // No-fill is not permanent: retry with backoff (60s, 120s, ... capped
        // 5 min) while composed, instead of staying dark all session. The
        // strip stays 0dp until a load succeeds, so no empty black bar.
        LaunchedEffect(failed,attempt){
            if(failed&&!loaded){
                delay(minOf(60_000L*(attempt+1),300_000L))
                failed=false
                attempt++
                Log.i(LOG_TAG,"admob_banner_retry_$attempt")
                adView.loadAd(AdRequest.Builder().build())
            }
        }
        Box(Modifier.fillMaxWidth().background(Color.Black)
            .height(if(loaded)adSize.height.dp else 0.dp)){
            AndroidView(factory={
                adView.apply{
                    setAdSize(adSize)
                    adUnitId=unitId
                    adListener=object:AdListener(){
                        override fun onAdLoaded(){
                            loaded=true
                            Log.i(LOG_TAG,"admob_banner_loaded")
                        }
                        override fun onAdFailedToLoad(error:LoadAdError){
                            failed=true
                            Log.w(LOG_TAG,"admob_banner_failed_code_${error.code}")
                        }
                    }
                    loadAd(AdRequest.Builder().build())
                }
            },modifier=Modifier.fillMaxWidth())
        }
    }

    override fun showPrivacyOptions(activity:Activity) {
        if(stopped||!consentRequested)return
        if(consentInformation.privacyOptionsRequirementStatus!=
            ConsentInformation.PrivacyOptionsRequirementStatus.REQUIRED)return
        UserMessagingPlatform.showPrivacyOptionsForm(activity){ _ ->
            if(!consentInformation.canRequestAds()){
                enabled=false
                ad=null
                finish()
            }else{
                LevelPlayPrivacySettings.setGDPRConsent(
                    consentInformation.consentStatus==ConsentInformation.ConsentStatus.OBTAINED)
                LevelPlayPrivacySettings.setCCPA(true)
            }
        }
    }

    /** Saved premium session never verified at startup (account() pending
     * or failed): revalidate on a real decode and initialize ads if the
     * ad-free subscription expired. Premium vigente stays ad-free because
     * adsSuppressed() remains true after a successful check. */
    private fun revalidateEntitlement(activity:Activity){
        if(CommerceSession.shouldHideAds||nativeAuth.sessionToken()==null||
            CommerceSession.entitlementChecked||
            !entitlementRevalidating.compareAndSet(false,true))return
        Log.i(LOG_TAG,"entitlement_revalidate_on_decode")
        CoroutineScope(Dispatchers.IO).launch{
            try{runCatching{nativeAuth.account()}}finally{
                entitlementRevalidating.set(false)
            }
            withContext(Dispatchers.Main){
                if(!stopped&&!activity.isFinishing&&!activity.isDestroyed&&
                    !adsSuppressed()&&!enabled)
                    initialize(activity)
            }
        }
    }

    override fun onSavedResult(activity:Activity,operationId:String,saved:Boolean,
        directive:AdsDirective?) {
        flushReports()
        if(directive!=null){
            // Server policy is authoritative: it already applied grace,
            // pacing, daily cap and the verified ads-free entitlement.
            when(AdsDirectivePolicy.action(directive,CommerceSession.shouldHideAds)){
                AdsDirectivePolicy.Action.SKIP->{
                    if(adsSuppressed())revalidateEntitlement(activity)
                    requestLoadWhenReady() // be ready for the next required ad
                    return
                }
                AdsDirectivePolicy.Action.SKIP_PREMIUM->{
                    // Entitlement changed after the decode: never show.
                    report(directive.token,"skipped","premium_local");return
                }
                AdsDirectivePolicy.Action.SHOW->{
                    val token=directive.token!!
                    if(adsSuppressed()){
                        // Server already decided this user is not premium,
                        // but the local saved session is still unverified:
                        // revalidate + initialize for the next decode and
                        // report this slot benignly (never a user miss).
                        revalidateEntitlement(activity)
                        report(token,"skipped","not_ready");return
                    }
                    if(!enabled&&!consentRequested)initialize(activity)
                if(!consentInformation.canRequestAds()){
                    report(token,"skipped","consent");return
                }
                if(enabled&&ad?.isAdReady()!=true&&activity.hasWindowFocus()&&
                    !activity.isFinishing&&!activity.isDestroyed){
                    // Wait briefly for the preload instead of wasting the
                    // required slot; load failure reports skipped/load_failed.
                    requestLoadWhenReady()
                    deferAd(activity,operationId,true,"ad_loading",token)
                    return
                }
                showOrContinue(activity,operationId,success=true,partial=false,
                    killSwitchEnabled=consentInformation.canRequestAds(),
                    onContinue={},serverToken=token)
                    return
                }
                AdsDirectivePolicy.Action.LEGACY->Unit // local pacing below
            }
        }
        if(adsSuppressed()){
            clearDeferred()
            revalidateEntitlement(activity)
            return
        }
        // If consent/init failed earlier (e.g. no network at startup), retry
        // initialization on a real decode instead of staying dark all session.
        if(!enabled&&!consentRequested)initialize(activity)
        // QA is triggered by a successful file decode even if history persistence failed.
        showOrContinue(activity,operationId,success=(saved||qaEveryFile),partial=false,
            killSwitchEnabled=consentInformation.canRequestAds(),onContinue={})
    }
    fun initializeAfterConsent(activity:Activity,appKey:String,adUnitId:String,consent:Consent) {
        if(adsSuppressed())return
        if(!consent.cmpCompleted||!consent.advertisingAllowed||consent.childDirected||enabled)return
        if(!appKey.matches(Regex("[A-Za-z0-9_-]{6,80}"))||!adUnitId.matches(Regex("[A-Za-z0-9_-]{6,80}")))return
        LevelPlayPrivacySettings.setGDPRConsent(consent.gdprConsent)
        LevelPlayPrivacySettings.setCCPA(consent.doNotSell)
        LevelPlayPrivacySettings.setCOPPA(consent.childDirected)
        enabled=true
        Log.i(LOG_TAG,"levelplay_init_requested")
        LevelPlay.init(activity.applicationContext,LevelPlayInitRequest.Builder(appKey).build(),object:LevelPlayInitListener {
            override fun onInitFailed(error:LevelPlayInitError){
                lastAdErrorCode=error.errorCode
                Log.w(LOG_TAG,"levelplay_init_failed_code_${error.errorCode}")
                enabled=false
                consentRequested=false // Allow a later retry after network recovery.
                ad=null
                loading=false
                finish()
            }
            override fun onInitSuccess(configuration:LevelPlayConfiguration){
                if(!enabled||stopped)return
                Log.i(LOG_TAG,"levelplay_init_ok")
                ad=LevelPlayInterstitialAd(adUnitId).also { item ->
                    item.setListener(object:LevelPlayInterstitialAdListener {
                        override fun onAdLoaded(info:LevelPlayAdInfo){
                            loading=false
                            lastAdErrorCode=null
                            Log.i(LOG_TAG,"ad_loaded")
                            deferredActivity?.get()?.let { active ->
                                active.window.decorView.post {flushDeferred(active)}
                            }
                        }
                        override fun onAdLoadFailed(error:LevelPlayAdError){
                            loading=false
                            lastAdErrorCode=error.errorCode
                            deferredAttempt?.token?.let{token->
                                report(token,"skipped","load_failed");clearDeferred()}
                            retryAfterElapsed=SystemClock.elapsedRealtime()+LOAD_RETRY_MS
                            Log.w(LOG_TAG,"ad_load_failed_code_${error.errorCode}_retry_later")
                            deferredActivity?.get()?.let { active ->
                                showQaFeedback(active,"sin anuncio, error ${error.errorCode}")
                            }
                        }
                        override fun onAdDisplayed(info:LevelPlayAdInfo){
                            shown=true
                            loading=false
                            Log.i(LOG_TAG,"ad_displayed")
                            report(pendingToken,"displayed")
                            val day=System.currentTimeMillis()/86400000
                            val count=if(preferences.getLong("day",-1)==day)preferences.getInt("count",0)else 0
                            preferences.edit().putLong("last",System.currentTimeMillis()).putLong("day",day).putInt("count",count+1).apply()
                        }
                        override fun onAdDisplayFailed(error:LevelPlayAdError,info:LevelPlayAdInfo){
                            lastAdErrorCode=error.errorCode
                            report(pendingToken,"failed","display_failed")
                            pendingToken=null
                            Log.w(LOG_TAG,"ad_display_failed_code_${error.errorCode}")
                            finish()
                            requestLoadWhenReady()
                        }
                        override fun onAdClicked(info:LevelPlayAdInfo){}
                        override fun onAdClosed(info:LevelPlayAdInfo){
                            Log.i(LOG_TAG,"ad_closed")
                            report(pendingToken,"closed")
                            pendingToken=null
                            finish()
                            requestLoadWhenReady()
                        }
                        override fun onAdInfoChanged(info:LevelPlayAdInfo){}
                    })
                }
                requestLoadWhenReady()
                flushDeferred(activity)
            }
        })
    }
    /** Caller persists a complete result first. Skips/failures continue immediately. */
    fun showOrContinue(activity:Activity,operationId:String,success:Boolean,partial:Boolean,
        killSwitchEnabled:Boolean,onContinue:()->Unit,serverToken:String?=null) {
        val once=AtomicBoolean(false);val continuation={if(once.compareAndSet(false,true))onContinue()}
        if(serverToken!=null&&CommerceSession.shouldHideAds){
            report(serverToken,"skipped","premium_local");continuation();return}
        if(serverToken==null&&adsSuppressed()){clearDeferred();continuation();return}
        // A failed initial auction must not disable all future ads in this session.
        requestLoadWhenReady()
        if(qaEveryFile&&success&&!partial&&killSwitchEnabled&&
            !activity.isFinishing&&!activity.isDestroyed&&
            operationId.matches(Regex("[A-Za-z0-9_-]{8,80}"))){
            if(!activity.hasWindowFocus()){
                deferAd(activity,operationId,success,"window_focus",serverToken)
                continuation()
                return
            }
            if(enabled&&ad?.isAdReady()!=true){
                deferAd(activity,operationId,success,"ad_loading",serverToken)
                continuation()
                return
            }
        }
        val now=System.currentTimeMillis();val day=now/86400000
        val count=if(preferences.getLong("day",-1)==day)preferences.getInt("count",0)else 0
        // Server-required ads bypass local pacing/cap: the server applied
        // its own pacing and cap before issuing the token.
        val blockedByPacing=serverToken==null&&!qaEveryFile&&now-preferences.getLong("last",0)<MIN_INTERVAL_MS
        val blockedByDailyCap=serverToken==null&&!qaEveryFile&&count>=MAX_DAILY_ADS
        if(!enabled||!killSwitchEnabled||!success||partial||pending!=null||
            activity.isFinishing||activity.isDestroyed||!activity.hasWindowFocus()||
            !operationId.matches(Regex("[A-Za-z0-9_-]{8,80}"))||!consumed.add(operationId)||
            blockedByPacing||blockedByDailyCap||ad?.isAdReady()!=true) {
            Log.i(LOG_TAG,when{
                !enabled->"skip_not_initialized"
                !killSwitchEnabled->"skip_consent"
                !success||partial->"skip_no_saved_result"
                blockedByDailyCap->"skip_daily_cap"
                blockedByPacing->"skip_pacing"
                ad?.isAdReady()!=true->"skip_not_loaded"
                else->"skip_other"
            })
            val feedback=when{
                !killSwitchEnabled->"UMP no permite anuncios"
                !enabled->"LevelPlay no inicializado"
                !success||partial->"resultado no valido"
                pending!=null->"otro anuncio activo"
                !activity.hasWindowFocus()->"pantalla sin foco"
                blockedByDailyCap->"limite diario alcanzado"
                blockedByPacing->"esperando intervalo"
                ad?.isAdReady()!=true&&lastAdErrorCode!=null->"sin anuncio, error ${lastAdErrorCode}"
                ad?.isAdReady()!=true&&loading->"cargando anuncio"
                ad?.isAdReady()!=true->"anuncio no disponible"
                else->"presentacion omitida"
            }
            showQaFeedback(activity,feedback)
            if(serverToken!=null)report(serverToken,"skipped",when{
                !killSwitchEnabled->"consent"
                ad?.isAdReady()!=true->"not_ready"
                pending!=null->"not_ready"
                else->"not_shown"
            })
            continuation();return
        }
        if(consumed.size>500)consumed.clear()
        pending=continuation;shown=false;pendingToken=serverToken
        try{
            Log.i(LOG_TAG,"ad_show_requested")
            ad?.showAd(activity)
        }catch(_:Exception){
            Log.w(LOG_TAG,"ad_show_exception")
            showQaFeedback(activity,"error al mostrar anuncio")
            report(pendingToken,"failed","display_failed");pendingToken=null
            finish()
        }
    }
    private fun finish(){val next=pending;pending=null;next?.invoke()}
    /** Called when consent is withdrawn or the owning Activity is destroyed. */
    override fun stop(){
        stopped=true
        bannerReady.value=false
        enabled=false
        loading=false
        clearDeferred()
        finish()
        ad=null
    }
}
