package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import com.ghostdeveloper.spdecode.BuildConfig
import com.ghostdeveloper.spdecode.NativeCommerceAuth
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage

/** Startup installs a callback, never starts Firebase before explicit opt-in. */
class CloudPushInitializer:ContentProvider() {
    override fun onCreate():Boolean {
        val c=context?.applicationContext?:return false
        val jobScope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
        // Registration dedupe: configure()/syncAccount()/onNewToken() can
        // all fire for the same token+account in one process (and across
        // resumes). Only a hash of token+account id is persisted, marked
        // after a successful register, at most once per interval; token
        // rotation or an account change registers immediately.
        val pushPrefs=c.getSharedPreferences("spdecode-push-registration",
            android.content.Context.MODE_PRIVATE)
        fun registrationHash(token:String,accountId:String?):String =
            java.security.MessageDigest.getInstance("SHA-256")
                .digest("$token|${accountId.orEmpty()}".toByteArray(Charsets.UTF_8))
                .joinToString(""){"%02x".format(it)}
        CloudNoticePush.syncAccount={ctx->
            if(CloudNotifications.enabled(ctx)&&CloudLegalConsent.accepted(ctx)&&
                NativeCommerceAuth(ctx).sessionToken()!=null&&
                BuildConfig.NOTICE_FIREBASE_APP_ID.isNotEmpty()&&
                FirebaseApp.getApps(ctx).isNotEmpty()){
                FirebaseMessaging.getInstance().token.addOnSuccessListener{token->
                    jobScope.launch {
                        val auth=NativeCommerceAuth(ctx)
                        val hash=registrationHash(token,auth.cachedAccountId())
                        val now=System.currentTimeMillis()
                        if(!CatalogSyncPolicy.shouldRegisterPush(
                                pushPrefs.getString("hash",null),
                                pushPrefs.getLong("at",0L),hash,now))
                            return@launch
                        runCatching{auth.registerPushToken(token)}.onSuccess {
                            pushPrefs.edit().putString("hash",hash)
                                .putLong("at",now).apply()
                        }
                    }
                }
            }
        }
        CloudNoticePush.revokeAccount={ctx->
            pushPrefs.edit().clear().apply()
            if(FirebaseApp.getApps(ctx).isNotEmpty()){
                val token=withTimeoutOrNull(5000){
                    suspendCoroutine<String?>{continuation->
                        FirebaseMessaging.getInstance().token.addOnCompleteListener{
                            continuation.resume(if(it.isSuccessful)it.result else null)
                        }
                    }
                }
                if(!token.isNullOrBlank()&&NativeCommerceAuth(ctx).sessionToken()!=null)
                    runCatching{NativeCommerceAuth(ctx).unregisterPushToken(token)}
            }
        }
        CloudNoticePush.configure={ctx,enabled->
            if(BuildConfig.NOTICE_FIREBASE_APP_ID.isNotEmpty()&&
               (!enabled||CloudLegalConsent.accepted(ctx))){
                val app=FirebaseApp.getApps(ctx).firstOrNull()?:if(enabled)
                    FirebaseApp.initializeApp(ctx,FirebaseOptions.Builder()
                        .setApplicationId(BuildConfig.NOTICE_FIREBASE_APP_ID)
                        .setApiKey(BuildConfig.NOTICE_FIREBASE_API_KEY)
                        .setProjectId(BuildConfig.NOTICE_FIREBASE_PROJECT_ID)
                        .setGcmSenderId(BuildConfig.NOTICE_FIREBASE_SENDER_ID).build())
                    else null
                if(app!=null){
                    val messaging=FirebaseMessaging.getInstance()
                    messaging.isAutoInitEnabled=enabled
                    if(enabled){
                        messaging.subscribeToTopic(Q3.d(41,9,252,210,181,154,112,86,127,31,255,219,167,142,105,88,103,31,185))
                        CloudNoticePush.syncAccount(ctx)
                    }else{
                        jobScope.launch {
                            CloudNoticePush.revokeAccount(ctx)
                            messaging.unsubscribeFromTopic(Q3.d(41,9,252,210,181,154,112,86,127,31,255,219,167,142,105,88,103,31,185))
                            messaging.deleteToken()
                        }
                    }
                }
            }
        }
        if(CloudNotifications.enabled(c)&&CloudLegalConsent.accepted(c))
            CloudNoticePush.configure(c,true)
        return true
    }
    override fun query(u:Uri,p:Array<out String>?,s:String?,a:Array<out String>?,o:String?):Cursor?=null
    override fun getType(u:Uri):String?=null
    override fun insert(u:Uri,v:ContentValues?):Uri?=null
    override fun delete(u:Uri,s:String?,a:Array<out String>?):Int=0
    override fun update(u:Uri,v:ContentValues?,s:String?,a:Array<out String>?):Int=0
}
class CloudPushService:FirebaseMessagingService() {
    override fun onMessageReceived(message:RemoteMessage) {
        val id=message.data["noticeId"].orEmpty()
        val privateAccount=message.data["kind"]=="account"
        // Single entry point: general notices enqueue the authenticated
        // fetch and show their real title/body from show(); private
        // account alerts show only the generic privacy text.
        CloudNotifications.showPushHint(applicationContext,id,privateAccount)
    }
    override fun onDeletedMessages() {
        CloudNotifications.enqueue(applicationContext)
    }
    override fun onNewToken(token:String) {
        if(CloudNotifications.enabled(this)&&CloudLegalConsent.accepted(this)){
            // configure(true) already syncs the account registration;
            // calling syncAccount again here duplicated the request.
            CloudNoticePush.configure(this,true)
        }
    }
}
