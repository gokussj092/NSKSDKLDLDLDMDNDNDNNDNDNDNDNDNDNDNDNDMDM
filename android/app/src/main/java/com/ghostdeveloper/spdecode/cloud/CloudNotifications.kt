package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.media.AudioAttributes
import android.net.Uri
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.*
import com.ghostdeveloper.spdecode.BuildConfig
import com.ghostdeveloper.spdecode.MainActivity
import com.ghostdeveloper.spdecode.R
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException

/** Subscription policy: never replay notices published before user opt-in.
 * Convert local opt-in elapsed time to the trusted server clock at first sync;
 * device clock offset cancels, including incorrectly configured time zones.
 */
internal object NoticeSubscriptionPolicy {
    const val MAX_ALERTS_PER_SYNC=3
    private const val MAX_LOOKBACK=7L*24*60*60*1000
    fun cutoff(serverTime:Long,enabledAtWall:Long,deviceTime:Long):Long {
        require(serverTime>0)
        val elapsed=if(enabledAtWall>0)
            (deviceTime-enabledAtWall).coerceIn(0L,MAX_LOOKBACK) else 0L
        return serverTime-elapsed
    }
    fun eligible(createdAt:Long,expiresAt:Long,serverTime:Long,cutoff:Long):Boolean =
        createdAt>=cutoff && createdAt<=serverTime+5000L &&
            createdAt>=serverTime-MAX_LOOKBACK && expiresAt>serverTime &&
            expiresAt<=createdAt+MAX_LOOKBACK
}

/** Optional push implementation is installed only by the Cloud source set. */
internal object CloudNoticePush {
    var configure:(Context,Boolean)->Unit={_,_->}
    var syncAccount:(Context)->Unit={_->}
    var revokeAccount:suspend (Context)->Unit={_->}
}

internal object CloudNotifications {
    private val PREFS get() = Q3.d(41,9,252,210,181,154,112,86,127,31,255,219,167,139,101,72,43,29,225,200,168,150)
    private const val CHANNEL="service-notices-chime-v2"
    private const val LEGACY_CHANNEL="service-notices-v1"
    private const val ACCOUNT_CHANNEL="account-alerts-v1"
    private const val PERIODIC="service-notices-recovery"
    private const val IMMEDIATE="service-notices-refresh"
    private const val HISTORY="history"
    private const val MAX_HISTORY=50
    private val ID_REGEX=Regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
    private fun prefs(c:Context)=c.applicationContext.getSharedPreferences(PREFS,Context.MODE_PRIVATE)

    // Stable resource name instead of a generated R.raw integer, which can
    // change during Play updates. Android notification channels own their sound.
    private fun notificationSound(c:Context):Uri =
        Uri.parse("android.resource://" + c.packageName + "/raw/spdecode_notification")

    private fun ensureSoundChannel(c:Context) {
        if(Build.VERSION.SDK_INT<26)return
        val manager=c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        // Preserve a previous system-level mute or reduced importance when
        // moving from v1. Do not forcibly re-enable silenced notifications.
        val previous=manager.getNotificationChannel(LEGACY_CHANNEL)
        val importance=if(previous!=null && previous.importance<NotificationManager.IMPORTANCE_DEFAULT)
            previous.importance else NotificationManager.IMPORTANCE_DEFAULT
        val channel=NotificationChannel(
            CHANNEL,c.getString(R.string.notifications_title),importance)
        if(previous!=null && previous.sound==null) {
            channel.setSound(null,null)
        } else {
            val attributes=AudioAttributes.Builder()
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                .build()
            channel.setSound(notificationSound(c),attributes)
        }
        manager.createNotificationChannel(channel)
        val privateChannel=NotificationChannel(ACCOUNT_CHANNEL,
            "SP-DECODE · Cuenta y soporte",NotificationManager.IMPORTANCE_HIGH)
        manager.createNotificationChannel(privateChannel)
    }
    fun enabled(c:Context)=BuildConfig.SPDECODE_CLOUD_ENABLED && prefs(c).getBoolean("enabled",false)
    fun allowed(c:Context)=Build.VERSION.SDK_INT<33 || ContextCompat.checkSelfPermission(c,
        Manifest.permission.POST_NOTIFICATIONS)==PackageManager.PERMISSION_GRANTED
    fun setEnabled(c:Context,value:Boolean) {
        if(value && (!CloudLegalConsent.accepted(c)||!allowed(c)))return
        val preferences=prefs(c)
        val wasEnabled=preferences.getBoolean("enabled",false)
        val edit=preferences.edit().putBoolean("enabled",value)
        if(value && !wasEnabled) {
            // Persist before subscription, WorkManager and FCM can fetch.
            edit.putLong("opt_in_at_wall",System.currentTimeMillis())
                .remove("eligible_since_server")
        } else if(!value) {
            // Re-subscribing never resurrects stale notices.
            edit.remove("opt_in_at_wall").remove("eligible_since_server")
        }
        edit.commit()
        CloudNoticePush.configure(c,value)
        if(value)StreakReminders.schedule(c) else StreakReminders.cancel(c)
        if(value) {ensureSoundChannel(c);ensureScheduled(c);enqueue(c)} else {
            WorkManager.getInstance(c).cancelUniqueWork(PERIODIC)
            WorkManager.getInstance(c).cancelUniqueWork(IMMEDIATE)
            NotificationManagerCompat.from(c).cancelAll()
        }
    }
    fun ensureScheduled(c:Context) {
        if(!enabled(c)||!CloudLegalConsent.accepted(c))return
        val work=PeriodicWorkRequestBuilder<CloudNoticeWorker>(15,TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL,30,TimeUnit.SECONDS).build()
        WorkManager.getInstance(c).enqueueUniquePeriodicWork(PERIODIC,ExistingPeriodicWorkPolicy.KEEP,work)
    }
    fun enqueue(c:Context) {
        if(!enabled(c)||!allowed(c)||!CloudLegalConsent.accepted(c))return
        val work=OneTimeWorkRequestBuilder<CloudNoticeWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL,30,TimeUnit.SECONDS).build()
        WorkManager.getInstance(c).enqueueUniqueWork(IMMEDIATE,ExistingWorkPolicy.KEEP,work)
    }
    /** Push payloads carry only an id; arbitrary FCM text is never displayed.
     * General notices show nothing here: enqueue the authenticated feed fetch
     * and let show() post the real title/body (BigText) once, with no generic
     * placeholder to replace or leave behind if the fetch fails.
     * Private account alerts keep the generic text for privacy; the
     * authenticated account inbox remains authoritative for their content.
     */
    fun showPushHint(c:Context,id:String,privateAccount:Boolean){
        if(!enabled(c)||!allowed(c)||!CloudLegalConsent.accepted(c))return
        if(!id.matches(ID_REGEX))return
        if(!privateAccount){enqueue(c);return}
        ensureSoundChannel(c)
        val manager=NotificationManagerCompat.from(c)
        if(!manager.areNotificationsEnabled())return
        val intent=Intent(c,MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val tap=PendingIntent.getActivity(c,0,intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification=NotificationCompat.Builder(c,ACCOUNT_CHANNEL)
            .setSmallIcon(R.drawable.ic_service_notice)
            .setContentTitle("SP-DECODE")
            .setContentText("Tienes una actualización en tu cuenta")
            .setContentIntent(tap).setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPriority(NotificationCompat.PRIORITY_HIGH).build()
        try{manager.notify(id,0,notification)}
        catch(_:SecurityException){}
    }
    /** Kept for existing callers: fetch the authenticated feed, display nothing yet. */
    fun hint(c:Context,id:String) {
        if(id.matches(ID_REGEX))enqueue(c)
    }
    /** Local history of eligible general notices, newest first, capped at
     * MAX_HISTORY. Each entry has id/title/body/createdAt (epoch millis),
     * mirroring the feed field names. This is not the account inbox:
     * CommerceNotificationCenter stays the authenticated source for
     * private account/support notices, which are never stored here.
     */
    @Synchronized fun history(c:Context):List<org.json.JSONObject> =
        readHistory(prefs(c))
    private fun readHistory(preferences:android.content.SharedPreferences):
            List<org.json.JSONObject> {
        val array=try{org.json.JSONArray(preferences.getString(HISTORY,null)?:"[]")}
            catch(_:Exception){return emptyList()}
        val entries=mutableListOf<org.json.JSONObject>()
        for(i in 0 until minOf(array.length(),MAX_HISTORY*4)) {
            val n=array.optJSONObject(i)?:continue
            val id=n.optString("id");val title=n.optString("title")
            val text=n.optString("body");val created=n.optLong("createdAt",0L)
            if(!id.matches(ID_REGEX)||title.isBlank()||title.length>80||
                text.isBlank()||text.length>500||created<=0L)continue
            entries.add(org.json.JSONObject().put("id",id).put("title",title)
                .put("body",text).put("createdAt",created))
        }
        return entries.distinctBy{it.getString("id")}
            .sortedByDescending{it.getLong("createdAt")}.take(MAX_HISTORY)
    }
    /** Merge newly eligible notices into the stored history, deduped by id
     * (a re-fetched notice refreshes its stored copy), newest first.
     * Returns the JSON to persist alongside the seen set.
     */
    private fun mergedHistory(preferences:android.content.SharedPreferences,
            eligible:List<org.json.JSONObject>):String {
        val byId=linkedMapOf<String,org.json.JSONObject>()
        for(n in readHistory(preferences))byId[n.getString("id")]=n
        for(n in eligible)byId[n.getString("id")]=org.json.JSONObject()
            .put("id",n.getString("id")).put("title",n.getString("title"))
            .put("body",n.getString("body")).put("createdAt",n.getLong("createdAt"))
        val array=org.json.JSONArray()
        for(n in byId.values.sortedByDescending{it.getLong("createdAt")}
            .take(MAX_HISTORY))array.put(n)
        return array.toString()
    }
    @Synchronized fun show(c:Context,body:org.json.JSONObject) {
        if(!enabled(c)||!allowed(c)||!CloudLegalConsent.accepted(c))return
        val manager=NotificationManagerCompat.from(c)
        if(!manager.areNotificationsEnabled())return
        ensureSoundChannel(c)
        val list=body.getJSONArray("notices");require(list.length()<=20)
        // A missing server timestamp fails closed: older servers cannot safely
        // distinguish published-before-opt-in from newly published notices.
        val serverTime=body.optLong("serverTime",0L)
        if(serverTime<=0L)return
        val preferences=prefs(c)
        var cutoff=preferences.getLong("eligible_since_server",0L)
        if(cutoff<=0L) {
            // Older installations migrated from the legacy no-cutoff client
            // intentionally discard their first backlog; new opt-ins keep
            // notices created after the opt-in even before their first sync.
            cutoff=NoticeSubscriptionPolicy.cutoff(serverTime,
                preferences.getLong("opt_in_at_wall",0L),System.currentTimeMillis())
            preferences.edit().putLong("eligible_since_server",cutoff).commit()
        }
        val seen=preferences.getStringSet("seen",emptySet()).orEmpty().toMutableSet()
        val eligible=mutableListOf<org.json.JSONObject>()
        val retained=mutableSetOf<String>()
        for(i in 0 until list.length()) {
            val n=list.getJSONObject(i)
            val id=n.optString("id")
            retained.add(id)
            val title=n.optString("title");val text=n.optString("body")
            val created=n.optLong("createdAt",0L);val expiry=n.optLong("expiresAt",0L)
            val type=n.optString("type","general")
            val importance=n.optString("importance","normal")
            val delivery=n.optString("delivery","push")
            // Seen notices stay eligible for the local history (backfill on
            // first sync after this update); only alerting skips them below.
            if(!id.matches(ID_REGEX) ||
                title.isBlank() || title.length>80 || text.isBlank() || text.length>500 ||
                type !in setOf("general","update","maintenance","catalog","security") ||
                importance !in setOf("normal","important") ||
                delivery !in setOf("push","poll") ||
                !NoticeSubscriptionPolicy.eligible(created,expiry,serverTime,cutoff))continue
            eligible.add(n)
        }
        // Never create a notification storm after a long time offline.
        // Important notices take precedence, then most recent publication.
        val sorted=eligible.sortedWith(
            compareByDescending<org.json.JSONObject>{it.optString("importance")=="important"}
                .thenByDescending{it.optLong("createdAt")})
        for((index,n) in sorted.filter{it.getString("id") !in seen}.withIndex()) {
            val id=n.getString("id")
            if(index>=NoticeSubscriptionPolicy.MAX_ALERTS_PER_SYNC) {
                // Mark omitted older notices processed so they do not flood
                // subsequent reconnects. Admin history remains available.
                seen.add(id)
                continue
            }
            val title=n.getString("title");val text=n.getString("body")
            val expiry=n.getLong("expiresAt")
            val intent=Intent(c,MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            val tap=PendingIntent.getActivity(c,0,intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val notification=NotificationCompat.Builder(c,CHANNEL)
                .setSmallIcon(R.drawable.ic_service_notice)
                .setContentTitle(title).setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setContentIntent(tap).setAutoCancel(true)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setTimeoutAfter(expiry-serverTime)
                .setPriority(if(n.optString("importance")=="important")
                    NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            // Android 8+ notification channel preferences always take precedence.
            if(Build.VERSION.SDK_INT<26)notification.setSound(notificationSound(c))
            try {manager.notify(id,0,notification.build());seen.add(id)}
            catch(_:SecurityException){break}
        }
        // Persist every eligible notice (including ones past the alert cap
        // or already seen) so the local history is complete, in the same
        // edit as the seen set.
        preferences.edit().putStringSet("seen",seen.intersect(retained))
            .putString(HISTORY,mergedHistory(preferences,eligible)).apply()
    }
}

internal class CloudNoticeWorker(c:Context,p:WorkerParameters):CoroutineWorker(c,p) {
    override suspend fun doWork():Result {
        if(!CloudNotifications.enabled(applicationContext)||!CloudNotifications.allowed(applicationContext)||
            !CloudLegalConsent.accepted(applicationContext))return Result.success()
        return try {
            CloudNotifications.show(applicationContext,CloudDecodeClient(applicationContext).notifications())
            Result.success()
        }catch(e:CancellationException){throw e}
         catch(_:Exception){if(runAttemptCount<3)Result.retry() else Result.failure()}
    }
}
