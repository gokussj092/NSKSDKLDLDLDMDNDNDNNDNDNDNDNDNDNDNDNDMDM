package com.ghostdeveloper.spdecode.ads

import android.app.Activity
import android.content.Context
import android.os.SystemClock
import android.util.Log
import android.view.ViewGroup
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
import com.google.android.gms.ads.AdError
import com.google.android.gms.ads.AdListener
import com.google.android.gms.ads.AdRequest
import com.google.android.gms.ads.AdSize
import com.google.android.gms.ads.AdView
import com.google.android.gms.ads.FullScreenContentCallback
import com.google.android.gms.ads.LoadAdError
import com.google.android.gms.ads.MobileAds
import com.google.android.gms.ads.interstitial.InterstitialAd
import com.google.android.gms.ads.interstitial.InterstitialAdLoadCallback
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Online-only UMP consent and AdMob host. No mediation SDK is included.
 * Embedded banner is the primary format; the AdMob interstitial only runs
 * when its unit ID is configured at build time.
 * No file, decoded data, email, account identifier or API key enters the SDK.
 */
internal class AdMobAdsHost(context:Context):OnlineAds {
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
    private val preferences=context.applicationContext.getSharedPreferences("online_ad_frequency",Context.MODE_PRIVATE)
    private var ad:InterstitialAd?=null
    private var enabled=false
    private var pending:(()->Unit)?=null
    private var shown=false
    private val consumed=mutableSetOf<String>()
    private var consentRequested=false
    private val bannerReady=mutableStateOf(false)
    private var hostActivity:WeakReference<Activity>?=null
    /** One retained AdView per banner position (anchored = -1, inline
     * list slots = 0,1,2...). LazyColumn disposes off-screen items while
     * scrolling; destroying the AdView there meant every inline ad
     * restarted loading from 0dp and was gone before it ever filled.
     * Retaining the view + loaded state in the host lets the same loaded
     * ad reattach in its position, already filled, while the list moves. */
    private class BannerSlot(val adView:AdView,val adSize:AdSize){
        val loaded=mutableStateOf(false)
        var loading=false
        var attempt=0
        var retryJob:Job?=null
        var loadedAtElapsed=0L
        var impressed=false
        var visible=false
        var detachedAtElapsed=0L
        var needsLoad=false
    }
    private var lastVisibleInlineSlot=0
    private val inlineLoadQueue=mutableSetOf<Int>()
    private val bannerSlots=mutableMapOf<Int,BannerSlot>()
    private val bannerScope=CoroutineScope(Dispatchers.Main)
    private var pendingInlinePreload=0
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
            showQaFeedback(activity,"AdMob o UMP no disponible")
            return
        }
        requestLoadWhenReady()
        if(ad==null){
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
        const val MAX_RETAINED_INLINE_SLOTS=6
        const val MAX_PRELOAD_INLINE_SLOTS=1
        const val MAX_CONCURRENT_INLINE_LOADS=2
        const val INLINE_LOAD_DEBOUNCE_MS=400L
        const val BANNER_EXPIRY_MS=50L*60L*1000L
    }
    private fun requestLoadWhenReady(){
        if(adsSuppressed())return
        val unitId=BuildConfig.SPDECODE_ADMOB_INTERSTITIAL_ID
        if(unitId.isEmpty())return
        val now=SystemClock.elapsedRealtime()
        // Throttle network ad *loads*, not user-visible decode/catalog results.
        // No timer or automatic polling: next eligible result/close requests a load.
        if(stopped||!enabled||loading||ad!=null||
            now<retryAfterElapsed||
            (lastLoadRequestedElapsed!=Long.MIN_VALUE &&
                now-lastLoadRequestedElapsed<LOAD_COOLDOWN_MS))return
        loading=true
        lastLoadRequestedElapsed=now
        try{
            Log.i(LOG_TAG,"load_requested")
            InterstitialAd.load(appContext,unitId,AdRequest.Builder().build(),
                object:InterstitialAdLoadCallback(){
                    override fun onAdLoaded(loadedAd:InterstitialAd){
                        loading=false
                        lastAdErrorCode=null
                        Log.i(LOG_TAG,"ad_loaded")
                        loadedAd.fullScreenContentCallback=object:FullScreenContentCallback(){
                            override fun onAdShowedFullScreenContent(){
                                shown=true
                                Log.i(LOG_TAG,"ad_displayed")
                                report(pendingToken,"displayed")
                                val day=System.currentTimeMillis()/86400000
                                val count=if(preferences.getLong("day",-1)==day)preferences.getInt("count",0)else 0
                                preferences.edit().putLong("last",System.currentTimeMillis()).putLong("day",day).putInt("count",count+1).apply()
                            }
                            override fun onAdFailedToShowFullScreenContent(error:AdError){
                                lastAdErrorCode=error.code
                                report(pendingToken,"failed","display_failed")
                                pendingToken=null
                                ad=null
                                Log.w(LOG_TAG,"ad_display_failed_code_${error.code}")
                                finish()
                                requestLoadWhenReady()
                            }
                            override fun onAdDismissedFullScreenContent(){
                                Log.i(LOG_TAG,"ad_closed")
                                report(pendingToken,"closed")
                                pendingToken=null
                                ad=null
                                finish()
                                requestLoadWhenReady()
                            }
                            override fun onAdClicked(){}
                            override fun onAdImpression(){}
                        }
                        ad=loadedAd
                        deferredActivity?.get()?.let { active ->
                            active.window.decorView.post {flushDeferred(active)}
                        }
                    }
                    override fun onAdFailedToLoad(error:LoadAdError){
                        loading=false
                        lastAdErrorCode=error.code
                        deferredAttempt?.token?.let{token->
                            report(token,"skipped","load_failed");clearDeferred()}
                        retryAfterElapsed=SystemClock.elapsedRealtime()+LOAD_RETRY_MS
                        Log.w(LOG_TAG,"ad_load_failed_code_${error.code}_retry_later")
                        deferredActivity?.get()?.let { active ->
                            showQaFeedback(active,"sin anuncio, error ${error.code}")
                        }
                    }
                })
        }catch(_:RuntimeException){
            loading=false
            retryAfterElapsed=SystemClock.elapsedRealtime()+LOAD_RETRY_MS
            Log.w(LOG_TAG,"load_exception_retry_later")
        }
    }
    private val consentInformation=UserMessagingPlatform.getConsentInformation(context.applicationContext)

    override fun initialize(activity:Activity) {
        hostActivity=WeakReference(activity)
        if(stopped||!BuildConfig.SPDECODE_ADS_ENABLED)return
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
            // the permitted initialization (MobileAds + banner) now that
            // suppression cleared, instead of returning forever.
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
        enabled=true
        if(!mobileAdsInit){
            mobileAdsInit=true
            try{
                MobileAds.initialize(appContext){
                    Log.i(LOG_TAG,"admob_init_ok")
                    bannerReady.value=true
                    fulfillInlinePreload()
                    requestLoadWhenReady()
                }
            }catch(_:RuntimeException){
                mobileAdsInit=false
                enabled=false
                Log.w(LOG_TAG,"admob_init_exception")
            }
        }else{
            bannerReady.value=true
            fulfillInlinePreload()
            requestLoadWhenReady()
        }
    }

    private fun bannerAdSize():AdSize{
        val widthDp=appContext.resources.configuration.screenWidthDp
            .takeIf{it>0}?:(appContext.resources.displayMetrics.widthPixels/
                appContext.resources.displayMetrics.density).toInt()
        return AdSize.getCurrentOrientationAnchoredAdaptiveBannerAdSize(appContext,widthDp)
    }
    private fun bannerContext():Context=
        hostActivity?.get()?.takeIf{!it.isFinishing&&!it.isDestroyed}?:appContext
    private fun bannerSlot(slot:Int):BannerSlot?{
        val unitId=BuildConfig.SPDECODE_ADMOB_BANNER_ID
        if(unitId.isEmpty()||stopped||!bannerReady.value||adsSuppressed()||
            !consentInformation.canRequestAds())return null
        bannerSlots[slot]?.let{return it}
        val adSize=bannerAdSize()
        val adView=try{AdView(bannerContext())}catch(_:RuntimeException){
            Log.w(LOG_TAG,"admob_banner_create_exception_$slot");return null}
        adView.setAdSize(adSize)
        adView.adUnitId=unitId
        val state=BannerSlot(adView,adSize)
        bannerSlots[slot]=state
        adView.adListener=object:AdListener(){
            override fun onAdLoaded(){
                state.loading=false
                state.loaded.value=true
                state.loadedAtElapsed=SystemClock.elapsedRealtime()
                state.impressed=false
                state.attempt=0
                state.needsLoad=false
                Log.i(LOG_TAG,"admob_banner_loaded_$slot")
                drainInlineLoadQueue()
            }
            override fun onAdImpression(){state.impressed=true}
            override fun onAdFailedToLoad(error:LoadAdError){
                state.loading=false
                Log.w(LOG_TAG,"admob_banner_failed_${slot}_code_${error.code}")
                scheduleBannerRetry(slot,state)
                drainInlineLoadQueue()
            }
        }
        evictDistantInlineSlots(slot)
        // Anchored banner loads now; inline slots wait until the scroll
        // settles with the slot visible (see InlineBanner debounce), so a
        // fast fling does not burn requests on slots nobody saw.
        if(slot<0)loadBanner(state) else state.needsLoad=true
        return state
    }
    /** Keep only the nearest inline slots retained; a long catalog must
     * not accumulate one live AdView per ad position forever. */
    private fun evictDistantInlineSlots(current:Int){
        if(current<0)return
        while(bannerSlots.keys.count{it>=0}>MAX_RETAINED_INLINE_SLOTS){
            val candidates=bannerSlots.keys.filter{it>=0&&it!=current}
            // Destroying a loaded ad (or cancelling its load) is what made
            // ads vanish after a fast scroll: evict failed/loading slots
            // first, loaded ones only as a last resort, farthest first.
            val victim=candidates.filter{bannerSlots[it]?.loaded?.value!=true}
                .maxByOrNull{kotlin.math.abs(it-current)}
                ?:candidates.maxByOrNull{kotlin.math.abs(it-current)}?:return
            val state=bannerSlots.remove(victim)?:return
            state.retryJob?.cancel()
            inlineLoadQueue.remove(victim)
            (state.adView.parent as? ViewGroup)?.removeView(state.adView)
            try{state.adView.destroy()}catch(_:RuntimeException){}
        }
    }
    private fun loadBanner(state:BannerSlot){
        if(stopped||state.loading||state.loaded.value||adsSuppressed()||
            !consentInformation.canRequestAds())return
        state.loading=true
        state.needsLoad=false
        try{state.adView.loadAd(AdRequest.Builder().build())}
        catch(_:RuntimeException){
            state.loading=false
            val slot=bannerSlots.entries.firstOrNull{it.value===state}?.key?:-2
            scheduleBannerRetry(slot,state)
            drainInlineLoadQueue()
        }
    }
    /** Inline loads are queued by closeness to the visible slot and capped,
     * so one fast scroll cannot flood the same unit with requests that
     * mostly come back no-fill and leave every slot empty on return. */
    private fun requestInlineLoad(slot:Int){
        if(slot<0||stopped)return
        val state=bannerSlot(slot)?:return
        if(state.loaded.value||state.loading)return
        state.needsLoad=true
        inlineLoadQueue.add(slot)
        drainInlineLoadQueue()
    }
    private fun drainInlineLoadQueue(){
        if(stopped)return
        var active=bannerSlots.count{(slot,state)->slot>=0&&state.loading}
        while(active<MAX_CONCURRENT_INLINE_LOADS&&inlineLoadQueue.isNotEmpty()){
            val next=inlineLoadQueue.minByOrNull{kotlin.math.abs(it-lastVisibleInlineSlot)}?:return
            inlineLoadQueue.remove(next)
            val state=bannerSlots[next]?:continue
            if(state.loaded.value||state.loading||!state.needsLoad)continue
            // Only spend a request near what the user is actually looking at.
            if(kotlin.math.abs(next-lastVisibleInlineSlot)>2)continue
            loadBanner(state)
            if(state.loading)active++
        }
    }
    /** No-fill retry lives in the host, not in composition. It only spends
     * a new request while the slot is visible or next to the visible one;
     * far slots just mark needsLoad and load when the user comes back.
     * Backoff 20s, 40s, ... capped at 2 min. */
    private fun scheduleBannerRetry(slot:Int,state:BannerSlot){
        if(stopped||state.loaded.value)return
        state.needsLoad=true
        state.retryJob?.cancel()
        state.retryJob=bannerScope.launch{
            delay(minOf(20_000L*(state.attempt+1),120_000L))
            state.attempt++
            val near=slot<0||state.visible||
                kotlin.math.abs(slot-lastVisibleInlineSlot)<=1
            if(!near)return@launch
            Log.i(LOG_TAG,"admob_banner_retry_${slot}_${state.attempt}")
            if(slot>=0)requestInlineLoad(slot) else loadBanner(state)
        }
    }
    override fun preloadInlineBanners(count:Int){
        if(count<=0)return
        pendingInlinePreload=maxOf(pendingInlinePreload,count)
        fulfillInlinePreload()
    }
    private fun fulfillInlinePreload(){
        // Only the first slots ahead of the scroll position: preloading a
        // whole 200-app catalog would burn requests nobody sees.
        for(slot in 0 until minOf(pendingInlinePreload,MAX_PRELOAD_INLINE_SLOTS))
            bannerSlot(slot)
    }

    /** Anchored adaptive AdMob banner, embedded above the bottom
     * navigation. Hidden for premium, before UMP consent, without a
     * configured banner unit, or on no-fill (no empty black strip). */
    @Composable
    override fun Banner()=RetainedBanner(slot=-1,reserveHeight=false)

    /** Inline banner inside the Servers VPN list. Its height is reserved
     * from the start and the loaded ad is retained per slot, so it is
     * already filled in its position and stays visible while scrolling
     * instead of collapsing to 0dp and restarting on every pass. */
    @Composable
    override fun InlineBanner(slot:Int){
        // Debounce: only request once the scroll settles with this slot on
        // screen. Slots flung past never spend a request, and there is no
        // slot+1 preload chain flooding the unit ahead of the user.
        LaunchedEffect(slot,bannerReady.value){
            if(!bannerReady.value)return@LaunchedEffect
            lastVisibleInlineSlot=slot
            delay(INLINE_LOAD_DEBOUNCE_MS)
            requestInlineLoad(slot)
        }
        RetainedBanner(slot=slot,reserveHeight=true)
    }

    @Composable
    private fun RetainedBanner(slot:Int,reserveHeight:Boolean){
        if(!bannerReady.value||adsSuppressed()||
            !consentInformation.canRequestAds())return
        val state=bannerSlot(slot)?:return
        DisposableEffect(state){
            state.visible=true
            if(slot>=0)lastVisibleInlineSlot=slot
            // A loaded ad detached for a long time can expire or render
            // blank forever if we trust loaded==true: resume it, and
            // reload when it is past expiry instead of showing a hole.
            if(state.loaded.value){
                val age=SystemClock.elapsedRealtime()-state.loadedAtElapsed
                if(age>BANNER_EXPIRY_MS){
                    state.loaded.value=false
                    state.needsLoad=true
                    if(slot>=0)requestInlineLoad(slot) else loadBanner(state)
                }else try{state.adView.resume()}catch(_:RuntimeException){}
            }else if(state.needsLoad&&slot<0)loadBanner(state)
            // Detach only: never destroy on dispose. LazyColumn disposes
            // off-screen items during scroll; the retained loaded ad must
            // survive and reattach in the same position.
            onDispose{
                state.visible=false
                state.detachedAtElapsed=SystemClock.elapsedRealtime()
                (state.adView.parent as? ViewGroup)?.removeView(state.adView)
            }
        }
        Box(Modifier.fillMaxWidth().background(Color.Black)
            .height(if(reserveHeight||state.loaded.value)state.adSize.height.dp else 0.dp)){
            AndroidView(factory={
                (state.adView.parent as? ViewGroup)?.removeView(state.adView)
                state.adView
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
                bannerReady.value=false
                finish()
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
                    if(BuildConfig.SPDECODE_ADMOB_INTERSTITIAL_ID.isEmpty()){
                        // Embedded banner only: no fullscreen unit is
                        // configured, so report the slot benignly.
                        report(token,"skipped","not_ready");return
                    }
                    if(!enabled&&!consentRequested)initialize(activity)
                    if(!consentInformation.canRequestAds()){
                        report(token,"skipped","consent");return
                    }
                    if(enabled&&ad==null&&activity.hasWindowFocus()&&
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
            if(enabled&&ad==null){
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
            blockedByPacing||blockedByDailyCap||ad==null) {
            Log.i(LOG_TAG,when{
                !enabled->"skip_not_initialized"
                !killSwitchEnabled->"skip_consent"
                !success||partial->"skip_no_saved_result"
                blockedByDailyCap->"skip_daily_cap"
                blockedByPacing->"skip_pacing"
                ad==null->"skip_not_loaded"
                else->"skip_other"
            })
            val feedback=when{
                !killSwitchEnabled->"UMP no permite anuncios"
                !enabled->"AdMob no inicializado"
                !success||partial->"resultado no valido"
                pending!=null->"otro anuncio activo"
                !activity.hasWindowFocus()->"pantalla sin foco"
                blockedByDailyCap->"limite diario alcanzado"
                blockedByPacing->"esperando intervalo"
                ad==null&&lastAdErrorCode!=null->"sin anuncio, error ${lastAdErrorCode}"
                ad==null&&loading->"cargando anuncio"
                ad==null->"anuncio no disponible"
                else->"presentacion omitida"
            }
            showQaFeedback(activity,feedback)
            if(serverToken!=null)report(serverToken,"skipped",when{
                !killSwitchEnabled->"consent"
                ad==null->"not_ready"
                pending!=null->"not_ready"
                else->"not_shown"
            })
            continuation();return
        }
        if(consumed.size>500)consumed.clear()
        pending=continuation;shown=false;pendingToken=serverToken
        try{
            Log.i(LOG_TAG,"ad_show_requested")
            ad?.show(activity)
        }catch(_:Exception){
            Log.w(LOG_TAG,"ad_show_exception")
            showQaFeedback(activity,"error al mostrar anuncio")
            report(pendingToken,"failed","display_failed");pendingToken=null
            ad=null
            finish()
        }
    }
    private fun finish(){val next=pending;pending=null;next?.invoke()}
    /** Called when consent is withdrawn or the owning Activity is destroyed. */
    override fun stop(){
        stopped=true
        pendingInlinePreload=0
        inlineLoadQueue.clear()
        bannerSlots.values.forEach{state->
            state.retryJob?.cancel()
            (state.adView.parent as? ViewGroup)?.removeView(state.adView)
            try{state.adView.destroy()}catch(_:RuntimeException){}
        }
        bannerSlots.clear()
        bannerReady.value=false
        enabled=false
        loading=false
        clearDeferred()
        finish()
        ad=null
    }
}
