package com.ghostdeveloper.spdecode.offline

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.os.PersistableBundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.mutableStateOf
import androidx.activity.result.contract.ActivityResultContracts
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * Isolated native Offline UI. All configuration decoding and NPV P-256
 * generation are JNI/C++; Kotlin only handles UI, SAF and Keystore storage.
 */
class MainActivity : ComponentActivity() {
    private val ui=OfflineUiState()
    private val showBrandedSplash=mutableStateOf(true)
    private lateinit var storage:OfflineSecureStore
    private val settings by lazy { getSharedPreferences("offline-ui-v1",MODE_PRIVATE) }
    private var pendingFile:Uri?=null
    private var pendingText:String?=null
    private var pendingName:String="document"
    private var pendingSuffix:String=""
    private var exportPayload:String=""
    private var exportingIdentity=false
    // Cold-start race fix: the saved NPV identity must be loaded before any
    // external file/text is decoded, otherwise a recipient .npvs opened from
    // a file manager fails with PRIVATE_KEY_REQUIRED despite a saved identity.
    private var identityLoaded=false
    private var queuedExternalIntent:Intent?=null

    private val supportedFiles=setOf(
        "hc","ehi","nm","npv","npv2","npv4","npvt","npvtsub","npvs",
        "dark","dt","dtunnel","darktunnel","hat","ziv","tls","ssc"
    )

    private val importer=registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if(uri!=null) importIncomingFile(uri)
    }
    private val identityImporter=registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if(uri!=null) Thread {
            val result=runCatching {
                val bytes=readBounded(uri,16384)
                try {
                    val text=String(bytes,Charsets.UTF_8)
                    val data=JSONObject(text)
                    require(data.optString("schema")=="spdecode.npvs.recipient.v1" &&
                        data.optString("publicKey").isNotBlank() &&
                        data.optString("privateKey").isNotBlank()) { "INVALID_IDENTITY" }
                    storage.storeIdentity(text)
                    storage.readIdentity()
                } finally {bytes.fill(0)}
            }
            runOnUiThread {
                result.onSuccess { ui.identity=it;ui.message=txt("identity_saved",ui.language) }
                    .onFailure { ui.error=OfflineUiError(
                        if(ui.language=="es")"Identidad incorrecta" else "Invalid identity",
                        if(ui.language=="es")"El archivo no contiene una identidad NPV válida. Necesitas las claves originales correspondientes." else "This file does not contain a valid NPV identity. Use the matching original keys."
                    ) }
            }
        }.start()
    }
    private val exporter=registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if(uri!=null && exportPayload.isNotEmpty()) {
            val value=exportPayload
            Thread {
                val ok=runCatching {
                    contentResolver.openOutputStream(uri)?.use {
                        it.write(value.toByteArray(Charsets.UTF_8))
                    } ?: error("Unable to export")
                }.isSuccess
                runOnUiThread {
                    ui.message=txt(if(ok)"export_success" else "export_failed",ui.language)
                    exportPayload=""
                    exportingIdentity=false
                }
            }.start()
        } else {
            exportPayload=""
            exportingIdentity=false
        }
    }

    override fun onCreate(savedInstanceState:Bundle?) {
        val splashStarted=SystemClock.elapsedRealtime()
        super.onCreate(savedInstanceState)
        // Screen capture and recording are intentionally unrestricted in Offline.
        storage=OfflineSecureStore(applicationContext)
        ui.language=settings.getString("language","system")?.takeIf {
            key->supportedOfflineLanguages.any{it.first==key}
        }?:"system"
        setBars()
        setContent {
            if(showBrandedSplash.value) OfflineSplashScreen(ui.language)
            else OfflineScreen(ui,OfflineActions(
                importFile={importer.launch(arrayOf("*/*"))},
                copyResult={ui.result?.let{copy(it)}},
                exportResult={
                    ui.result?.let {
                        exportPayload=it
                        exporter.launch(ui.fileName.orEmpty().substringBeforeLast('.')+".json")
                    }
                },
                clearResult={
                    ui.result=null
                    ui.fileName=null
                    ui.extension=""
                    ui.message=null
                },
                decodeText={beginText(it)},
                retryWithCredentials={password,hwid,recipient->
                    val requestedIdentity=ui.pendingPrompt?.requireIdentity==true
                    val pasted=recipient.trim()
                    if(pasted.isNotEmpty() && !isValidIdentityJson(pasted)){
                        // A bare public key (or any non-identity text) must not
                        // override the saved identity nor fail as a generic
                        // decode error. Keep the prompt so an empty retry can
                        // use the saved identity.
                        ui.error=readableDecodeError("INVALID_IDENTITY_JSON","npvs",ui.language)
                    }else{
                        ui.pendingPrompt=null
                        // A password-protected NPVS must NOT receive an unused
                        // saved recipient identity: the authenticated modes are distinct.
                        val identity=pasted.takeIf{it.isNotEmpty()}
                            ?: if(requestedIdentity) ui.identity.orEmpty() else ""
                        decodeAttempt(password,hwid,identity)
                    }
                },
                dismissPrompt={ui.pendingPrompt=null},
                selectHistory={item->
                    ui.result=item.json;ui.fileName=item.filename
                    ui.extension=item.extension;ui.tab=0;ui.message=null
                },
                deleteHistory={item->deleteHistory(item)},
                deleteSelected={ids->deleteHistoryItems(ids)},
                clearHistory={clearHistory()},
                favoriteHistory={item->toggleFavorite(item)},
                createIdentity={generateIdentity()},
                importIdentity={identityImporter.launch(arrayOf("application/json","*/*"))},
                exportIdentity={
                    ui.identity?.let{
                        exportPayload=it;exportingIdentity=true
                        exporter.launch("npv-identity.json")
                    }
                },
                deleteIdentity={deleteIdentity()},
                copyValue={value->copy(value)},
                setLanguage={lang->
                    ui.language=lang
                    settings.edit().putString("language",lang).apply()
                },
                openUrl={url->
                    try { startActivity(Intent(Intent.ACTION_VIEW,Uri.parse(url))) }
                    catch (_:Exception) {ui.message=txt("open_link_failed",ui.language)}
                },
            ))
        }
        // Match the online startup: initialize stored history behind a branded
        // splash, show it for a minimum 1.6 s and never block longer than 5 s.
        val splashHandler=Handler(Looper.getMainLooper())
        splashHandler.postDelayed({showBrandedSplash.value=false},5_000L)
        Thread {
            // Identity first: external intents wait for it (see queue below).
            val identity=runCatching{storage.readIdentity()}
            val records=runCatching{storage.load()}
            runOnUiThread {
                identity.onSuccess{ui.identity=it}.onFailure{
                    ui.message=txt("identity_invalid",ui.language)
                }
                identityLoaded=true
                records.onSuccess{ui.history=it}.onFailure{
                    ui.message=txt("history_unavailable",ui.language)
                }
                val queued=queuedExternalIntent
                queuedExternalIntent=null
                if(queued!=null)handleExternalIntent(queued)
                else if(ui.pendingPrompt?.errorMessage=="PRIVATE_KEY_REQUIRED" &&
                        ui.identity!=null){
                    // Prompt was shown before the identity finished loading:
                    // retry automatically with the saved identity.
                    ui.pendingPrompt=null
                    decodeAttempt(recipient=ui.identity.orEmpty())
                }
                val remaining=(1_600L-(SystemClock.elapsedRealtime()-splashStarted))
                    .coerceAtLeast(0L)
                splashHandler.postDelayed({showBrandedSplash.value=false},remaining)
            }
        }.start()
        if(savedInstanceState==null)handleExternalIntent(intent)
    }

    override fun onNewIntent(intent:Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleExternalIntent(intent)
    }

    /** Files offered by Android's Open With and Share dialogs are read through
     * granted content URIs. Never assume a provider filename proves compatibility.
     */
    private fun handleExternalIntent(shared:Intent?) {
        val incoming=shared?:return
        if(!identityLoaded){
            queuedExternalIntent=incoming
            return
        }
        val action=incoming.action?:return
        if(action !in setOf(Intent.ACTION_VIEW,Intent.ACTION_SEND,Intent.ACTION_SEND_MULTIPLE))return
        if(action==Intent.ACTION_SEND_MULTIPLE){
            ui.error=readableDecodeError("UNSUPPORTED_FORMAT","multiple",ui.language)
            return
        }
        val attached=if(action==Intent.ACTION_SEND) {
            if(Build.VERSION.SDK_INT>=33)
                incoming.getParcelableExtra(Intent.EXTRA_STREAM,Uri::class.java)
            else {
                @Suppress("DEPRECATION")
                incoming.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            }
        }else null
        val uri=attached ?: incoming.data ?: incoming.clipData?.let {
            if(it.itemCount>0)it.getItemAt(0).uri else null
        }
        if(uri!=null){
            if(uri.scheme!="content"&&uri.scheme!="file"){
                ui.error=readableDecodeError("UNSUPPORTED_FORMAT","",ui.language)
            }else importIncomingFile(uri)
            return
        }
        if(action==Intent.ACTION_SEND){
            val plain=incoming.getStringExtra(Intent.EXTRA_TEXT)
            if(!plain.isNullOrBlank()) beginText(plain)
            else ui.error=readableDecodeError("UNSUPPORTED_FORMAT","",ui.language)
        }
    }

    private fun importIncomingFile(uri:Uri) {
        if(ui.busy){
            ui.error=readableDecodeError("BUSY","",ui.language)
            return
        }
        val filename=nameOf(uri).ifBlank{"document"}
        val guess=filename.substringAfterLast('.', "").lowercase()
        val fallback=uri.lastPathSegment.orEmpty().substringAfterLast('.', "").lowercase()
        val suffix=if(guess in supportedFiles)guess else fallback.takeIf{it in supportedFiles}?:guess
        if(suffix !in supportedFiles){
            ui.error=readableDecodeError("UNSUPPORTED_FORMAT",suffix,ui.language)
            return
        }
        pendingFile=uri
        pendingText=null
        pendingName=filename
        pendingSuffix=suffix
        ui.tab=0
        ui.pendingPrompt=null
        ui.error=null
        decodeAttempt()
    }

    private fun setBars() {
        // Single AMOLED theme: bars are always black.
        @Suppress("DEPRECATION")
        window.statusBarColor=android.graphics.Color.BLACK
        @Suppress("DEPRECATION")
        window.navigationBarColor=android.graphics.Color.BLACK
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility=0
    }

    private fun nameOf(uri:Uri):String {
        var cursor:Cursor?=null
        return try {
            cursor=contentResolver.query(uri,arrayOf(OpenableColumns.DISPLAY_NAME),null,null,null)
            val index=cursor?.getColumnIndex(OpenableColumns.DISPLAY_NAME)?:-1
            if(cursor?.moveToFirst()==true && index>=0)
                cursor.getString(index)?.take(255) ?: "document"
            else "document"
        }catch (_:Exception){"document"}finally{cursor?.close()}
    }

    private fun readBounded(uri:Uri,limit:Int):ByteArray {
        return try {
            contentResolver.openInputStream(uri)?.use{ stream->
                val out=ByteArrayOutputStream()
                val buffer=ByteArray(8192)
                while(true){
                    val read=stream.read(buffer)
                    if(read<0)break
                    if(out.size()+read>limit)error("FILE_TOO_LARGE")
                    out.write(buffer,0,read)
                }
                out.toByteArray()
            }?:error("FILE_UNAVAILABLE")
        }catch(error:SecurityException){
            throw IllegalArgumentException("FILE_UNAVAILABLE",error)
        }catch(error:java.io.IOException){
            throw IllegalArgumentException("FILE_UNAVAILABLE",error)
        }
    }

    private fun beginText(text:String) {
        val value=text.trim()
        if(value.isBlank() || value.length>250_000){
            ui.error=readableDecodeError("INVALID_TEXT","",ui.language);return
        }
        if(value.lowercase().startsWith("npvtunnel://join")){
            // Historical NPV cloud/creator link: retired by NPV in 124.0.23.
            // Recognize it with the same honest answer the app gives.
            ui.error=readableDecodeError("NPV_CREATOR_SERVICE_RETIRED","npvs",ui.language)
            return
        }
        val first=value.substringBefore("://").lowercase()
        val npv=first in setOf("npvt","npvt-ssh","npvt-vless","npvt-vmess","npv")
        val dark=first in setOf("dt","dtunnel","dark","darktunnel","dark-tunnel")
        val zivpn=first=="zivpn"
        val tls=first=="tls"
        val ssc=first=="ssc"
        val netmod=first.startsWith("nm-") || !value.contains("://")
        if(!npv && !netmod && !dark && !zivpn && !tls && !ssc){
            ui.error=readableDecodeError("UNSUPPORTED_TEXT","",ui.language);return
        }
        pendingFile=null
        pendingText=if(first.startsWith("nm-")&&value.contains("://"))
            value.substringAfter("://").trim() else value
        pendingName=when {npv->"NPV text";dark->"Dark Tunnel text";zivpn->"ZIVPN text";tls->"TLS Tunnel text";ssc->"SSC Custom text";else->"NetMod text"}
        pendingSuffix=when {npv->"npv";dark->"dark";zivpn->"zivpn";tls->"tls";ssc->"ssc";else->"autotext"}
        ui.pendingPrompt=null
        decodeAttempt()
    }

    private fun decodeAttempt(pass:String="",hwid:String="",recipient:String="") {
        if(ui.busy)return
        ui.busy=true;ui.message=null;ui.error=null
        val file=pendingFile;val text=pendingText
        val suffix=pendingSuffix;val name=pendingName
        Thread {
            val result=runCatching {
                val bytes=if(file!=null)readBounded(file,4*1024*1024)
                    else (text?:error("EMPTY_FILE")).toByteArray(Charsets.UTF_8)
                try {
                    val decoded=NativeOffline.decodeNative(bytes,suffix,pass,hwid,recipient)
                    try{
                        val source=StandardCharsets.UTF_8.newDecoder()
                            .onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(decoded)).toString()
                        val parsed=JSONTokener(source).nextValue()
                        require(parsed is JSONObject || parsed is JSONArray){"INVALID_JSON"}
                        if(source.indexOf('\n')<0 && source.length<800_000)
                            if(parsed is JSONObject)parsed.toString(2) else (parsed as JSONArray).toString(2)
                        else source
                    }finally{decoded.fill(0)}
                }finally{bytes.fill(0)}
            }
            runOnUiThread {
                ui.busy=false
                result.onSuccess{json->
                    ui.result=json
                    ui.fileName=name
                    ui.extension=suffix
                    ui.tab=0
                    ui.message=txt("decode_success",ui.language)
                    val record=OfflineRecord(UUID.randomUUID().toString(),name,suffix,
                        json,System.currentTimeMillis())
                    Thread {
                        val outcome=runCatching{storage.save(record);storage.load()}
                        runOnUiThread {
                            outcome.onSuccess{ui.history=it}
                                .onFailure{ui.message=txt("history_unavailable",ui.language)}
                        }
                    }.start()
                }.onFailure{problem->
                    val reason=problem.message.orEmpty()
                    when(reason){
                        "PASSWORD_REQUIRED"->ui.pendingPrompt=OfflinePrompt(requirePassword=true,
                            errorMessage=reason)
                        "HWID_REQUIRED"->ui.pendingPrompt=OfflinePrompt(requireHwid=true,
                            errorMessage=reason)
                        "HWID_PASSWORD_REQUIRED"->ui.pendingPrompt=OfflinePrompt(
                            requirePassword=true,requireHwid=true,errorMessage=reason)
                        "PRIVATE_KEY_REQUIRED"->{
                            val saved=ui.identity
                            if(saved!=null && recipient.isEmpty()){
                                decodeAttempt(pass,hwid,saved)
                            } else ui.pendingPrompt=OfflinePrompt(requireIdentity=true,errorMessage=reason)
                        }
                        "RECIPIENT_MISMATCH","NPV_RECIPIENT_MISMATCH"->{
                            ui.pendingPrompt=OfflinePrompt(requireIdentity=true,errorMessage=reason)
                        }
                        else->ui.error=readableDecodeError(reason,suffix,ui.language)
                    }
                }
            }
        }.start()
    }

    private fun isValidIdentityJson(value:String):Boolean = try {
        val data=JSONObject(value)
        data.optString("schema")=="spdecode.npvs.recipient.v1" &&
            data.optString("publicKey").isNotBlank() &&
            data.optString("privateKey").isNotBlank()
    }catch (_:Exception){false}

    private fun copy(text:String) {
        val clip=ClipData.newPlainText("SP-DECODE Offline",text)
        if(Build.VERSION.SDK_INT>=33)clip.description.extras=
            PersistableBundle().apply{putBoolean(ClipDescription.EXTRA_IS_SENSITIVE,true)}
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
        ui.message=txt("copied",ui.language)
    }

    private fun generateIdentity() {
        if(ui.busy)return
        ui.busy=true
        Thread {
            val result=runCatching {
                val json=NativeOffline.generateIdentityNative()
                storage.storeIdentity(json)
                storage.readIdentity()
            }
            runOnUiThread {
                ui.busy=false
                result.onSuccess {
                    ui.identity=it
                    ui.message=txt("identity_saved",ui.language)
                }.onFailure{ui.message=txt("identity_invalid",ui.language)}
            }
        }.start()
    }

    private fun deleteIdentity() {
        Thread {
            val ok=runCatching{storage.removeIdentity()}.isSuccess
            runOnUiThread {
                if(ok)ui.identity=null
                ui.message=txt(if(ok)"identity_deleted" else "identity_invalid",ui.language)
            }
        }.start()
    }

    private fun deleteHistory(item:OfflineRecord) {
        Thread {
            val result=runCatching{storage.delete(item.id);storage.load()}
            runOnUiThread{
                result.onSuccess{ui.history=it}
                    .onFailure{ui.message=txt("history_unavailable",ui.language)}
            }
        }.start()
    }

    private fun deleteHistoryItems(ids:Set<String>) {
        Thread {
            val result=runCatching{
                ids.forEach{storage.delete(it)}
                storage.load()
            }
            runOnUiThread{
                result.onSuccess{ui.history=it}
                    .onFailure{ui.message=txt("history_unavailable",ui.language)}
            }
        }.start()
    }

    private fun clearHistory() {
        Thread {
            val result=runCatching{storage.clear();storage.load()}
            runOnUiThread{
                result.onSuccess{ui.history=it}
                    .onFailure{ui.message=txt("history_unavailable",ui.language)}
            }
        }.start()
    }

    private fun toggleFavorite(record:OfflineRecord) {
        Thread {
            val result=runCatching{
                storage.save(record.copy(favorite=!record.favorite))
                storage.load()
            }
            runOnUiThread {
                result.onSuccess{ui.history=it}
                    .onFailure{ui.message=txt("history_unavailable",ui.language)}
            }
        }.start()
    }
}
