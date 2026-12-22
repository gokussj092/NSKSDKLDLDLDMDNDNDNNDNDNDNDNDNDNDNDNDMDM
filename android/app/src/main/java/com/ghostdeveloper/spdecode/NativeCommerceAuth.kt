package com.ghostdeveloper.spdecode

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialInterruptedException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialUnsupportedException
import androidx.credentials.exceptions.NoCredentialException
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Native Android account connector. Google verifies identity through Android
 * Credential Manager, Better Auth verifies the signed ID token server-side.
 * No in-app WebView, no Google password interception and no API keys in prefs.
 */
internal class NativeCommerceAuth(private val context:Context) {
    /** A diagnostic identifier, never a bearer or Google ID token.
     * suspendedUntil carries the server's SUPPORT_SUSPENDED deadline (ISO),
     * when present; it is timing metadata, never a credential. */
    internal class AuthFailure(val code:String,val suspendedUntil:String?=null)
        :IllegalStateException(code)
    companion object {
        // Support differential protocol capability, learned once per process:
        // null = unknown, false = old server without action=sync/unread, so
        // the fallback never pays a failed probe on every drawer/screen open.
        @Volatile internal var supportSyncSupported:Boolean?=null
        @Volatile internal var supportUnreadSupported:Boolean?=null
        @Volatile private var supportUnreadCache:Int=-1
        @Volatile private var supportUnreadCacheAt:Long=0L
        internal fun noteSupportUnread(total:Int){
            supportUnreadCache=total.coerceAtLeast(0)
            supportUnreadCacheAt=System.currentTimeMillis()
        }
        internal fun cachedSupportUnread(maxAgeMs:Long):Int? =
            supportUnreadCache.takeIf{it>=0 &&
                System.currentTimeMillis()-supportUnreadCacheAt in 0..maxAgeMs}
        internal fun invalidateSupportUnread(){
            supportUnreadCache=-1;supportUnreadCacheAt=0L
        }
        // Error codes an old server returns for an unknown support action.
        internal fun supportActionUnsupported(code:String):Boolean = code in setOf(
            "MOBILE_AUTH_BAD_REQUEST","MOBILE_AUTH_ENDPOINT_MISSING",
            "SUPPORT_SYNC_UNSUPPORTED","SUPPORT_ACTION_UNSUPPORTED",
            "UNKNOWN_ACTION","UNSUPPORTED_ACTION","ACTION_UNSUPPORTED")
        internal fun diagnostic(error:Throwable):String {
            val code=(error as? AuthFailure)?.code
                ?: (error as? IllegalStateException)?.message.orEmpty()
            return code.takeIf{it.matches(Regex("[A-Z][A-Z0-9_]{2,64}"))}
                ?: "NATIVE_AUTH_FAILED"
        }
    }
    private fun hostActivity():Activity {
        var current:Context=context
        repeat(8) {
            val activity=current as? Activity
            if(activity!=null)return activity
            current=(current as? ContextWrapper)?.baseContext
                ?:throw AuthFailure("ACTIVITY_REQUIRED")
        }
        throw AuthFailure("ACTIVITY_REQUIRED")
    }
    private val prefs=context.getSharedPreferences(Q3.d(41,9,252,210,181,154,112,86,127,31,241,219,167,155,105,6,41,6,229,202,163,151,103,70,111,18,229,236,205,180,147,117),Context.MODE_PRIVATE)
    private val keyAlias=Q3.d(41,9,252,210,181,154,112,86,13,18,255,194,163,136,126,72,47,54,251,194,181,150,109,76,44,62,246,174)
    private fun encrypt(value:String):String {
        val storage=KeyStore.getInstance("AndroidKeyStore").apply{load(null)}
        val key=(storage.getKey(keyAlias,null) as? SecretKey)?:run {
            val generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore")
            generator.init(KeyGenParameterSpec.Builder(keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).build())
            generator.generateKey()
        }
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,key)
        val iv=cipher.iv
        return Base64.encodeToString(iv+cipher.doFinal(value.toByteArray(Charsets.UTF_8)),
            Base64.NO_WRAP)
    }
    private fun decrypt(value:String):String {
        val bytes=Base64.decode(value,Base64.NO_WRAP)
        if(bytes.size<29)throw IllegalStateException("SESSION_INVALID")
        val storage=KeyStore.getInstance("AndroidKeyStore").apply{load(null)}
        val key=storage.getKey(keyAlias,null) as? SecretKey
            ?:throw IllegalStateException("SESSION_KEY_MISSING")
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,key,GCMParameterSpec(128,bytes.copyOfRange(0,12)))
        return String(cipher.doFinal(bytes.copyOfRange(12,bytes.size)),Charsets.UTF_8)
    }
    fun sessionToken():String? {
        val stored=prefs.getString("session",null)?:return null
        return try{decrypt(stored).takeIf{it.length in 24..1024}}
        catch(_:Exception){prefs.edit().remove("session").apply();null}
    }
    fun restoreCachedIdentity(){
        if(sessionToken()==null)return
        if(CommerceSession.user!=null)return
        val cached=prefs.getString("profile",null)?:return
        runCatching{CommerceSession.restore(JSONObject(decrypt(cached)))}
    }
    fun cachedAccountId():String? {
        if(sessionToken()==null)return null
        return runCatching{JSONObject(decrypt(prefs.getString("profile",null)?:return null))
            .optString("id").takeIf{it.isNotBlank()}}.getOrNull()
    }
    private fun cacheIdentity(snapshot:JSONObject){
        val user=snapshot.optJSONObject("user")?:return
        val copy=JSONObject().put("id",user.optString("id"))
            .put("name",user.optString("name"))
            .put("username",user.optString("username"))
            .put("email",user.optString("email"))
            .put("avatar",user.optString("avatar"))
        val text=copy.toString()
        if(text.length<=125_000)
            runCatching{prefs.edit().putString("profile",encrypt(text)).apply()}
    }
    private fun wipeSession(){
        invalidateSupportUnread()
        com.ghostdeveloper.spdecode.cloud.StreakReminders.clear(context)
        prefs.edit().remove("session").remove("profile").commit()
        CommerceSession.clear()
    }
    private fun save(token:String) {
        require(token.length in 24..1024 && !token.any{it.isWhitespace()})
        if(!prefs.edit().putString("session",encrypt(token)).commit())
            throw IllegalStateException("SESSION_NOT_PERSISTED")
    }
    private suspend fun http(op:Int,method:String="GET",body:JSONObject?=null,
        authenticated:Boolean=false,readTimeoutMs:Int?=null):Pair<JSONObject,String?> = withContext(Dispatchers.IO){
        val m=when(method){"GET"->0;"POST"->1;"PATCH"->2;else->throw IllegalArgumentException("METHOD")}
        val q=NativeProfileRules.r(op,m,"")
        require(q.size>=16){"ROUTE"}
        val connection=URL(q[0]).openConnection() as HttpURLConnection
        try{
            connection.instanceFollowRedirects=false
            connection.connectTimeout=8000
            connection.readTimeout=readTimeoutMs?:q[13].toInt()
            connection.requestMethod=method
            connection.setRequestProperty(q[2],q[3])
            connection.setRequestProperty(q[4],q[5])
            if(q[11].isNotEmpty())connection.setRequestProperty(q[11],q[12])
            if(authenticated){
                val token=sessionToken()?:throw IllegalStateException("SIGN_IN_REQUIRED")
                connection.setRequestProperty(q[6],q[7]+token)
            }
            if(method!="GET"){
                connection.doOutput=true
                connection.setRequestProperty(q[8],q[1])
                connection.setRequestProperty(q[9],q[10])
                val bytes=(body?:JSONObject()).toString().toByteArray(Charsets.UTF_8)
                require(bytes.size<=q[14].toInt())
                connection.outputStream.use{it.write(bytes)}
            }
            val status=connection.responseCode
            if(status !in 200..299){
                val errorObject=runCatching{
                    connection.errorStream?.use{stream->
                        val buffer=ByteArray(4096)
                        val count=stream.read(buffer)
                        if(count>0)JSONObject(String(buffer,0,count,Charsets.UTF_8))
                            .optJSONObject("error") else null
                    }
                }.getOrNull()
                val returned=errorObject?.optString("code")
                val suspendedUntil=errorObject?.optString("suspendedUntil")
                    ?.takeIf{it.isNotBlank()}
                val known=returned?.takeIf{it.matches(Regex("[A-Z][A-Z0-9_]{2,64}"))}
                val error=known?:when(status){
                    400->"MOBILE_AUTH_BAD_REQUEST"
                    401->"SIGN_IN_REQUIRED"
                    403->"NOT_AUTHORIZED"
                    404->"MOBILE_AUTH_ENDPOINT_MISSING"
                    409->"AUTH_CONFLICT"
                    503->"SERVICE_UNAVAILABLE"
                    else->"MOBILE_AUTH_HTTP_"+status
                }
                throw AuthFailure(error,suspendedUntil)
            }
            if(!connection.contentType.orEmpty().startsWith(q[10]))
                throw IllegalStateException("INVALID_RESPONSE")
            val output=ByteArrayOutputStream()
            val responseLimit=q[15].toInt()
            connection.inputStream.use{input->
                val buffer=ByteArray(4096)
                while(true){
                    val n=input.read(buffer)
                    if(n<0)break
                    if(output.size()+n>responseLimit)throw IllegalStateException("RESPONSE_TOO_LARGE")
                    output.write(buffer,0,n)
                }
            }
            Pair(JSONObject(output.toString(Charsets.UTF_8.name())),
                connection.getHeaderField(q[17]))
        } finally {connection.disconnect()}
    }
    suspend fun signInWithGoogle(acceptedPolicies:Boolean):JSONObject {
        if(!acceptedPolicies)throw IllegalStateException("CONSENT_REQUIRED")
        val config=try { http(1).first }
            catch(e:AuthFailure){throw AuthFailure(
                if(e.code=="MOBILE_AUTH_ENDPOINT_MISSING")"NATIVE_AUTH_NOT_DEPLOYED"
                else e.code)}
        if(!config.optBoolean("enabled",false))
            throw AuthFailure("NATIVE_AUTH_DISABLED_ON_SERVER")
        val clientId=config.optString("googleWebClientId")
        if(!clientId.endsWith(".apps.googleusercontent.com") || clientId.length>256)
            throw AuthFailure("GOOGLE_WEB_CLIENT_ID_UNAVAILABLE")
        // This is an explicit "Continue with Google" button; Google specifies
        // GetSignInWithGoogleOption here, rather than the silent/bottom-sheet
        // GetGoogleIdOption intended for sign-in suggestions.
        val options=GetSignInWithGoogleOption.Builder(clientId).build()
        // Credential Manager needs the foreground Activity, not an application
        // or locale-wrapped non-Activity context.
        val activity=hostActivity()
        val credential=try {
            CredentialManager.create(activity).getCredential(
                activity,GetCredentialRequest.Builder()
                    .addCredentialOption(options).build()
            ).credential
        }catch(e:GetCredentialCancellationException){
            throw AuthFailure("GOOGLE_SIGN_IN_CANCELLED")
        }catch(e:NoCredentialException){
            throw AuthFailure("GOOGLE_NO_AVAILABLE_CREDENTIAL")
        }catch(e:GetCredentialProviderConfigurationException){
            throw AuthFailure("GOOGLE_CREDENTIAL_PROVIDER_MISCONFIGURED")
        }catch(e:GetCredentialUnsupportedException){
            throw AuthFailure("GOOGLE_CREDENTIAL_PROVIDER_UNSUPPORTED")
        }catch(e:GetCredentialInterruptedException){
            throw AuthFailure("GOOGLE_CREDENTIAL_INTERRUPTED")
        }catch(e:GetCredentialException){
            throw AuthFailure("GOOGLE_CREDENTIAL_PICKER_FAILED")
        }
        if(credential !is CustomCredential ||
            credential.type!=GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL)
            throw AuthFailure("GOOGLE_CREDENTIAL_REQUIRED")
        val idToken=try{GoogleIdTokenCredential.createFrom(credential.data).idToken}
            catch(_:Exception){throw AuthFailure("GOOGLE_ID_TOKEN_INVALID")}
        val body=JSONObject().put("provider","google").put("idToken",
            JSONObject().put("token",idToken))
            .put("acceptedTerms","2026-11-10")
            .put("acceptedPrivacy","2026-11-10")
        val response=http(2,"POST",body)
        if(response.first.optBoolean("redirect",false))
            throw AuthFailure("GOOGLE_NATIVE_TOKEN_FLOW_UNSUPPORTED")
        val session=response.second?.takeIf{it.isNotBlank()}
            ?:response.first.optString("token").takeIf{it.isNotBlank()}
            ?:throw AuthFailure("SESSION_NOT_ISSUED")
        save(session)
        return try {
            account()?:throw AuthFailure("SESSION_NOT_CONFIRMED")
        }catch(e:AuthFailure){throw e}
        catch(_:Exception){throw AuthFailure("ACCOUNT_SESSION_UNAVAILABLE")}
    }
    suspend fun account():JSONObject?{
        if(sessionToken()==null){CommerceSession.clear();return null}
        val response=try{http(3,authenticated=true).first}
            catch(e:AuthFailure){
                if(e.code=="SIGN_IN_REQUIRED")wipeSession()
                return null
            }catch(_:Exception){return null}
        // A temporary commerce outage is not session revocation. Keep the
        // Android Keystore-encrypted bearer for recovery after server rollout,
        // but don't expose cached entitlements while authentication is offline.
        if(!response.optBoolean("authEnabled",true)){
            CommerceSession.clear();return null
        }
        if(response.isNull("user")||response.optJSONObject("user")==null){
            wipeSession();return null
        }
        val streak=response.optJSONObject("streak")
        if(streak?.has("timeZoneLocked")==true && !streak.optBoolean("timeZoneLocked")){
            // Only an IANA zone is proposed. Dates, progress and credits are never sent.
            runCatching { http(4,"POST",JSONObject()
                .put("timeZone",java.time.ZoneId.systemDefault().id),true).first }
                .getOrNull()?.optJSONObject("streak")?.let{response.put("streak",it)}
        }
        CommerceSession.update(response)
        cacheIdentity(response)
        runCatching{com.ghostdeveloper.spdecode.cloud.StreakReminders.sync(context,
            response.getJSONObject("user").getString("id"),response.optJSONObject("streak"))}
        // The app may have started before Google/email sign-in. At startup FCM
        // had no authenticated account to bind the device token to; register it
        // after every confirmed account session so background support/purchase
        // notifications work without needing another app launch.
        runCatching{
            com.ghostdeveloper.spdecode.cloud.CloudNoticePush.syncAccount(context)
        }
        return response
    }
    /** Profile edits use the persistent authenticated account session. */
    suspend fun editProfile(name:String,username:String,avatarData:String?,
        replaceAvatar:Boolean):JSONObject {
        val normalizedName=name.trim()
        val normalizedHandle=username.trim().lowercase(java.util.Locale.ROOT)
        if(!NativeProfileRules.validDisplayName(normalizedName) ||
            !NativeProfileRules.validUsername(normalizedHandle))
            throw AuthFailure("INVALID_PROFILE")
        if(replaceAvatar && avatarData!=null &&
            (avatarData.length>115000 || !avatarData.startsWith("data:image/jpeg;base64,")))
            throw AuthFailure("INVALID_AVATAR")
        val body=JSONObject().put("name",normalizedName).put("username",normalizedHandle)
        if(replaceAvatar)body.put("avatarData",avatarData ?: JSONObject.NULL)
        val result=http(5,"PATCH",body,true).first
        // Use the mutation response merged over the last snapshot; only a
        // cold cache with a non-snapshot response falls back to GET account.
        val localUser=JSONObject().put("name",normalizedName)
            .put("username",normalizedHandle)
        if(replaceAvatar)localUser.put("avatar",avatarData ?: JSONObject.NULL)
        val patch=JSONObject().put("user",localUser)
        mergePatchFields(patch,result)
        val merged=CommerceSession.applyAccountPatch(patch)
            ?:return account()?:throw AuthFailure("ACCOUNT_SESSION_UNAVAILABLE")
        cacheIdentity(merged)
        return merged
    }
    suspend fun redeemGift(code:String):JSONObject {
        val normalized=code.trim()
        if(!Regex("SPG-[A-Za-z0-9_-]{22}").matches(normalized))
            throw AuthFailure("GIFT_INVALID")
        val result=http(6,"POST",JSONObject().put("code",normalized),true).first
        // No GET account after redeeming: merge credits/adsFree/entitlements
        // from the response when the server sends them. Entering the account
        // page still refreshes authoritatively.
        CommerceSession.applyAccountPatch(result)?.let{cacheIdentity(it)}
        return result
    }
    suspend fun changeAccountPassword(current:String?,newPassword:String):JSONObject {
        if(newPassword.length !in 12..128 || (current!=null&&current.length !in 1..128))
            throw AuthFailure("INVALID_PASSWORD")
        val body=JSONObject().put("newPassword",newPassword)
        if(current!=null)body.put("currentPassword",current)
        val result=http(7,"PATCH",body,true).first
        val patch=JSONObject().put("user",JSONObject().put("hasPassword",true))
        mergePatchFields(patch,result)
        return CommerceSession.applyAccountPatch(patch)
            ?:account()?:throw AuthFailure("ACCOUNT_SESSION_UNAVAILABLE")
    }
    /** Copy account-shaped fields from a mutation response over a local patch. */
    private fun mergePatchFields(patch:JSONObject,result:JSONObject){
        val source=result.optJSONObject("account")?:result.optJSONObject("snapshot")?:result
        for(key in listOf("user","credits","adsFree","streak")){
            val incoming=source.optJSONObject(key)?:continue
            val current=patch.optJSONObject(key)?:JSONObject()
            val keys=incoming.keys()
            while(keys.hasNext()){val field=keys.next();current.put(field,incoming.opt(field))}
            patch.put(key,current)
        }
        for(key in listOf("orders","entitlements"))
            source.optJSONArray(key)?.let{patch.put(key,it)}
    }
    suspend fun signInWithEmail(email:String,password:String):JSONObject{
        val identity=email.trim().lowercase(java.util.Locale.ROOT)
        if(identity.length !in 3..254||!identity.contains("@")||password.isEmpty()||
            password.length>128)throw AuthFailure("INVALID_CREDENTIALS")
        val response=http(8,"POST",
            JSONObject().put("email",identity).put("password",password)
                .put("rememberMe",true))
        val session=response.second?.takeIf{it.isNotBlank()}
            ?:response.first.optString("token").takeIf{it.isNotBlank()}
            ?:throw AuthFailure("SESSION_NOT_ISSUED")
        save(session)
        return account()?:throw AuthFailure("SESSION_NOT_CONFIRMED")
    }
    suspend fun reauthenticateWithGoogle(expectedId:String):JSONObject {
        val snapshot=signInWithGoogle(true)
        if(snapshot.optJSONObject("user")?.optString("id")!=expectedId)
            throw AuthFailure("ACCOUNT_CHANGED_REAUTH")
        return snapshot
    }
    suspend fun notificationInbox():JSONObject =
        http(9,authenticated=true).first
    suspend fun markNotification(id:String):JSONObject =
        http(9,"POST",
            JSONObject().put("action","read").put("id",id),true).first
    suspend fun markAllNotifications():JSONObject =
        http(9,"POST",
            JSONObject().put("action","read-all"),true).first
    suspend fun accountActivity():JSONObject =
        http(10,authenticated=true).first
    suspend fun registerPushToken(token:String):JSONObject {
        if(!token.matches(Regex("[A-Za-z0-9:_-]{32,512}")))
            throw AuthFailure("INVALID_PUSH_TOKEN")
        return http(9,"POST",
            JSONObject().put("action","register").put("token",token),true).first
    }
    suspend fun unregisterPushToken(token:String):JSONObject =
        http(9,"POST",
            JSONObject().put("action","unregister").put("token",token),true).first
    /** Resolve shared-v1 agent avatars in any support payload shape:
     * full inbox, differential delta, or a send/open/read response. */
    private fun resolveSupportAvatars(payload:JSONObject):JSONObject{
        if(payload.optString("avatarFormat")!="shared-v1")return payload
        val avatars=payload.optJSONObject("avatars")
        fun resolve(agent:JSONObject?){
            if(agent==null)return
            val ref=agent.optString("avatarRef").takeIf{it.matches(Regex("[a-f0-9]{64}"))}
            val avatar=ref?.let{avatars?.optString(it)}?.takeUnless{it.isBlank()||it=="null"}
            if(avatar!=null)agent.put("avatar",avatar)
            else if(agent.optString("avatar").isBlank())agent.put("avatar",JSONObject.NULL)
        }
        fun resolveThread(thread:JSONObject?){
            if(thread==null)return
            resolve(thread.optJSONObject("agent"))
            val messages=thread.optJSONArray("messages")
            for(n in 0 until (messages?.length()?:0))
                resolve(messages?.optJSONObject(n)?.optJSONObject("agent"))
        }
        val threads=payload.optJSONArray("threads")
        for(i in 0 until (threads?.length()?:0))resolveThread(threads?.optJSONObject(i))
        resolveThread(payload.optJSONObject("thread"))
        val messages=payload.optJSONArray("messages")
        for(n in 0 until (messages?.length()?:0))
            resolve(messages?.optJSONObject(n)?.optJSONObject("agent"))
        resolve(payload.optJSONObject("message")?.optJSONObject("agent"))
        return payload
    }
    /** Full inbox: initial load and old-server fallback only. The response
     * carries the differential `cursor` the sync loop continues from. */
    suspend fun supportInbox():JSONObject {
        val inbox=resolveSupportAvatars(http(11,authenticated=true).first)
        if(inbox.has("unreadTotal"))noteSupportUnread(inbox.optInt("unreadTotal",0))
        return inbox
    }
    /**
     * Differential long-poll on the SAME support route (op 11, POST):
     * {action:"sync",cursor,waitMs} -> only what changed since the cursor
     * ({cursor,threads:[summaries],messages:[new],unreadTotal,suspension,...}),
     * held by the server up to waitMs when nothing changed. Returns null when
     * the server does not implement it (old server): the caller then falls
     * back to spaced full-inbox refreshes and never probes again this process.
     */
    suspend fun supportSync(cursor:String?,waitMs:Int=25_000):JSONObject?{
        if(supportSyncSupported==false)return null
        val body=JSONObject().put("action","sync").put("waitMs",waitMs)
        if(!cursor.isNullOrBlank())body.put("cursor",cursor)
        val delta=try{
            http(11,"POST",body,true,readTimeoutMs=waitMs+15_000).first
        }catch(e:AuthFailure){
            if(supportActionUnsupported(e.code)){supportSyncSupported=false;return null}
            throw e
        }
        supportSyncSupported=true
        val resolved=resolveSupportAvatars(delta)
        if(resolved.has("unreadTotal"))noteSupportUnread(resolved.optInt("unreadTotal",0))
        return resolved
    }
    /**
     * Lightweight unread counter for the drawer badge:
     * {action:"unread"} -> {unreadTotal,cursor?}. Cached briefly and
     * invalidated by read/send/open, so opening the drawer repeatedly does
     * not re-download the whole inbox. Old servers fall back to the full
     * inbox once per open (capability remembered, no repeated probe).
     */
    suspend fun supportUnreadCount():Int{
        if(sessionToken()==null)return 0
        cachedSupportUnread(20_000)?.let{return it}
        if(supportUnreadSupported!=false){
            try{
                val result=http(11,"POST",
                    JSONObject().put("action","unread"),true).first
                if(result.has("unreadTotal")||result.has("unread")){
                    supportUnreadSupported=true
                    val total=result.optInt("unreadTotal",result.optInt("unread",0))
                    noteSupportUnread(total)
                    return total
                }
                supportUnreadSupported=false
            }catch(e:AuthFailure){
                if(!supportActionUnsupported(e.code))throw e
                supportUnreadSupported=false
            }
        }
        return supportInbox().optInt("unreadTotal",0)
    }
    suspend fun markSupportThreadRead(threadId:String):JSONObject{
        val result=resolveSupportAvatars(http(11,"POST",
            JSONObject().put("action","read").put("threadId",threadId),true).first)
        if(result.has("unreadTotal"))noteSupportUnread(result.optInt("unreadTotal",0))
        else invalidateSupportUnread()
        return result
    }
    suspend fun openSupportThread(subject:String,category:String,message:String,
        attachment:SupportImageAttachment?=null):JSONObject{
        val result=resolveSupportAvatars(http(11,"POST",
            supportThreadPayload(subject,category,message,attachment),true).first)
        invalidateSupportUnread()
        return result
    }
    suspend fun sendSupportMessage(threadId:String,message:String,
        attachment:SupportImageAttachment?=null):JSONObject{
        val result=resolveSupportAvatars(http(11,"POST",
            supportSendPayload(threadId,message,attachment),true).first)
        if(result.has("unreadTotal"))noteSupportUnread(result.optInt("unreadTotal",0))
        return result
    }
    /**
     * Descarga los bytes de una captura de soporte con la misma sesión.
     * [url] es la URL relativa autenticada que devuelve el listado
     * (attachment.url); nunca se sigue a otro origen ni se manda el token
     * fuera del origen propio: una URL absoluta o con ".." se rechaza.
     */
    suspend fun downloadSupportAttachment(url:String):ByteArray = withContext(Dispatchers.IO){
        val q=try{NativeProfileRules.r(21,0,url)}catch(_:Exception){
            throw IllegalArgumentException("INVALID_ATTACHMENT_URL")}
        val connection=URL(q[0]).openConnection() as HttpURLConnection
        try{
            connection.instanceFollowRedirects=false
            connection.connectTimeout=8000
            connection.readTimeout=30_000
            connection.requestMethod="GET"
            connection.setRequestProperty(q[2],"image/*")
            connection.setRequestProperty(q[4],q[5])
            val token=sessionToken()?:throw IllegalStateException("SIGN_IN_REQUIRED")
            connection.setRequestProperty(q[6],q[7]+token)
            val status=connection.responseCode
            if(status !in 200..299){
                val errorObject=runCatching{
                    connection.errorStream?.use{stream->
                        val buffer=ByteArray(4096)
                        val count=stream.read(buffer)
                        if(count>0)JSONObject(String(buffer,0,count,Charsets.UTF_8))
                            .optJSONObject("error") else null
                    }
                }.getOrNull()
                val known=errorObject?.optString("code")
                    ?.takeIf{it.matches(Regex("[A-Z][A-Z0-9_]{2,64}"))}
                throw AuthFailure(known?:when(status){
                    401->"SIGN_IN_REQUIRED"
                    403->"NOT_AUTHORIZED"
                    404->"ATTACHMENT_NOT_FOUND"
                    else->"MOBILE_AUTH_HTTP_"+status
                })
            }
            val type=connection.contentType.orEmpty().substringBefore(';').trim()
            if(type.isNotEmpty() && !type.startsWith("image/"))
                throw AuthFailure("INVALID_ATTACHMENT")
            val output=ByteArrayOutputStream()
            connection.inputStream.use{input->
                val buffer=ByteArray(16*1024)
                while(true){
                    val n=input.read(buffer)
                    if(n<0)break
                    if(output.size()+n>5*1024*1024)
                        throw AuthFailure("ATTACHMENT_TOO_LARGE")
                    output.write(buffer,0,n)
                }
            }
            output.toByteArray()
        } finally {connection.disconnect()}
    }
    suspend fun registerDeviceKey(device:NativeDeviceAccountGuard.DeviceKey,signature:String):JSONObject =
        http(12,"POST",JSONObject().put("keyId",device.keyId)
            .put("publicKey",device.publicKey).put("signature",signature),true).first
    suspend fun deletionChallenge(device:NativeDeviceAccountGuard.DeviceKey):JSONObject =
        http(13,"POST",
            JSONObject().put("keyId",device.keyId),true).first
    suspend fun deleteWithDevice(device:NativeDeviceAccountGuard.DeviceKey,
        challenge:JSONObject,signature:String):JSONObject{
        val result=http(14,"POST",JSONObject().put("method","device")
            .put("keyId",device.keyId)
            .put("challengeId",challenge.getString("challengeId"))
            .put("challenge",challenge.getString("challenge"))
            .put("signature",signature),true).first
        wipeSession()
        return result
    }
    suspend fun deleteWithGoogle(expectedId:String):JSONObject{
        reauthenticateWithGoogle(expectedId)
        val result=http(14,"POST",JSONObject().put("method","google"),true).first
        wipeSession()
        return result
    }
    suspend fun deleteWithPassword(password:String):JSONObject{
        if(password.isEmpty()||password.length>128)throw AuthFailure("INVALID_PASSWORD")
        val result=http(14,"POST",JSONObject().put("method","password")
            .put("password",password),true).first
        wipeSession()
        return result
    }
    /** Server-authoritative quote; amounts and taxes are never calculated here. */
    suspend fun quoteAdFree(provider:String,country:String):JSONObject {
        if(provider !in setOf("stripe","paypal") || !Regex("[A-Z]{2}").matches(country))
            throw AuthFailure("INVALID_CHECKOUT")
        val data=JSONObject().put("product","ads-free").put("provider",provider)
            .put("currency","USD").put("country",country).put("region","")
            .put("term","base")
        return http(15,"POST",data,true).first
    }
    suspend fun checkoutAdFree(provider:String,country:String,version:Int):String {
        if(version<1 || provider !in setOf("stripe","paypal") ||
            !Regex("[A-Z]{2}").matches(country))throw AuthFailure("INVALID_CHECKOUT")
        val body=JSONObject().put("product","ads-free")
            .put("provider",provider).put("currency","USD")
            .put("country",country).put("region","")
            .put("term","base").put("version",version)
            .put("idempotencyKey",java.util.UUID.randomUUID().toString())
            .put("acceptedTerms","2026-11-10")
        val response=http(16,"POST",body,true).first
        val checkout=response.optString("url")
        val url=runCatching{URL(checkout)}.getOrNull()
        val host=if(provider=="stripe")setOf("checkout.stripe.com") else
            setOf("www.paypal.com","www.sandbox.paypal.com")
        if(url==null || url.protocol!="https" || url.host !in host ||
            url.userInfo!=null || url.port!=-1)
            throw AuthFailure("INVALID_CHECKOUT_URL")
        return checkout
    }
    private fun purchaseInput(product:String,term:String,provider:String,currency:String,country:String,region:String,allowedIp:String):JSONObject {
        if(product !in setOf("api-ip","ads-free")||
            (product=="ads-free"&&term!="base")||
            (product=="api-ip"&&term !in setOf("base","1m","2m","3m","6m","12m"))||
            provider !in setOf("stripe","paypal","mercadopago")||currency !in setOf("USD","MXN","EUR")||
            (provider=="mercadopago"&&currency!="MXN")||!Regex("[A-Z]{2}").matches(country)||
            !Regex("[A-Z0-9-]{0,12}").matches(region)||
            (allowedIp.isNotBlank()&&(product!="api-ip"||!CommercialServerIp.isPublicLiteral(allowedIp))))
            throw AuthFailure("INVALID_CHECKOUT")
        return JSONObject().put("product",product).put("term",term).put("provider",provider)
            .put("currency",currency).put("country",country).put("region",region).put("allowedIp",allowedIp)
    }
    suspend fun quoteProduct(product:String,term:String,provider:String,currency:String,country:String,region:String,allowedIp:String):JSONObject =
        http(15,"POST",purchaseInput(product,term,provider,currency,country,region,allowedIp),true).first

    suspend fun checkoutProduct(product:String,term:String,provider:String,currency:String,country:String,region:String,
        allowedIp:String,version:Int,idempotencyKey:String):String {
        if(version<1||!Regex("[0-9a-f-]{36}").matches(idempotencyKey))throw AuthFailure("INVALID_CHECKOUT")
        val data=purchaseInput(product,term,provider,currency,country,region,allowedIp)
            .put("version",version).put("idempotencyKey",idempotencyKey).put("acceptedTerms","2026-11-10")
        val response=http(16,"POST",data,true).first
        val urlString=response.optString("url")
        val url=runCatching{URL(urlString)}.getOrNull()
        val hosts=when(provider){
            "stripe"->setOf("checkout.stripe.com")
            "paypal"->setOf("www.paypal.com","www.sandbox.paypal.com")
            else->setOf("www.mercadopago.com.mx","www.mercadopago.com","sandbox.mercadopago.com.mx")
        }
        if(url==null||url.protocol!="https"||url.host !in hosts||url.userInfo!=null||url.port!=-1)
            throw AuthFailure("INVALID_CHECKOUT_URL")
        return urlString
    }

    suspend fun editApiIp(entitlementId:String,ip:String):JSONObject {
        if(!CommercialServerIp.isPublicLiteral(ip))throw IllegalArgumentException("INVALID_PUBLIC_IP")
        val result=http(17,"PATCH",
            JSONObject().put("id",entitlementId).put("allowedIp",ip),true).first
        // Merge the mutation response (and the IP just confirmed) into the
        // cached snapshot instead of re-downloading the whole account.
        val patch=JSONObject()
        mergePatchFields(patch,result)
        if(patch.optJSONArray("entitlements")==null){
            val current=CommerceSession.snapshot?.optJSONArray("entitlements")
            if(current!=null){
                val copy=org.json.JSONArray(current.toString())
                for(i in 0 until copy.length()){
                    val item=copy.optJSONObject(i)?:continue
                    if(item.optString("id")==entitlementId){
                        item.put("allowed_ip",ip);item.put("allowedIp",ip)
                    }
                }
                patch.put("entitlements",copy)
            }
        }
        return CommerceSession.applyAccountPatch(patch)?:account()?:result
    }
    suspend fun signOut(){
        try{
            if(sessionToken()!=null){
                // Revoke only this device's private FCM token before session deletion.
                runCatching{com.ghostdeveloper.spdecode.cloud.CloudNoticePush.revokeAccount(context)}
                http(18,"POST",JSONObject(),true)
            }
        }finally{wipeSession()}
    }
}

/** Captura ya comprimida en el cliente (JPEG) lista para el contrato
 * Support attachment {mimeType,dataBase64}. */
internal data class SupportImageAttachment(val mimeType:String,val dataBase64:String){
    init{
        require(mimeType=="image/jpeg"){"INVALID_ATTACHMENT"}
        // ~1,5 MB de JPEG son ~2,0 M caracteres base64; margen pequeño.
        require(dataBase64.length in 1..2_100_000 &&
            dataBase64.none{it.isWhitespace()}){"INVALID_ATTACHMENT"}
    }
    fun toJson():JSONObject=JSONObject().put("mimeType",mimeType)
        .put("dataBase64",dataBase64)
}

internal fun supportThreadPayload(subject:String,category:String,message:String,
    attachment:SupportImageAttachment?=null):JSONObject{
    val payload=JSONObject().put("action","new").put("subject",subject)
        .put("category",category)
    // message es opcional cuando hay captura; sin captura va siempre,
    // igual que antes (compatibilidad con el servidor actual).
    if(message.isNotBlank() || attachment==null)payload.put("message",message)
    if(attachment!=null)payload.put("attachment",attachment.toJson())
    return payload
}

internal fun supportSendPayload(threadId:String,message:String,
    attachment:SupportImageAttachment?=null):JSONObject{
    val payload=JSONObject().put("action","send").put("threadId",threadId)
    if(message.isNotBlank() || attachment==null)payload.put("message",message)
    if(attachment!=null)payload.put("attachment",attachment.toJson())
    return payload
}
