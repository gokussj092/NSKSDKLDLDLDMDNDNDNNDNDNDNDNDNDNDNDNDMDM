package com.ghostdeveloper.spdecode.cloud

import com.ghostdeveloper.spdecode.Q3

import android.content.Context
import com.ghostdeveloper.spdecode.ServerVpnNewBadges
import com.ghostdeveloper.spdecode.parity.AndroidDecoderCatalog
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

data class ServerVpnApp(
    val id:String,
    val name:String,
    val icon:Bitmap,
    val decodeEnabled:Boolean,
    val methodRevision:Int=0,
    val maintenance:Boolean=false,
    // Honest-partial catalog: decoding works, some fields stay sealed.
    // Presentation only: the card shows a "(Partial)" label, nothing else.
    val partial:Boolean=false,
    val iconLoader:(()->Bitmap?)?=null,
)

/** All app images are the original, hash-checked PNGs supplied by the API. */
internal class ServerVpnCatalogRepository(
    context: Context,
    private val client: CloudDecodeClient,
) {
    private val app=context.applicationContext
    private val downloadPreferences=app.getSharedPreferences(Q3.d(41,9,252,210,181,154,112,86,127,18,241,219,175,129,99,76,103,26,241,201,165),Context.MODE_PRIVATE)
    private val vault=ServerVpnSecureCache(context)
    private val newBadges=ServerVpnNewBadges(context)
    // A Worker and a recreated Activity may open the same encrypted cache.
    private companion object {
        val mutex = Mutex()
        // Version cached in memory: currentVersion() used to decrypt, inflate
        // and JSON-parse the whole catalog just to read one integer, several
        // times per watch turn on the main thread (vitals OOM pattern).
        @Volatile var cachedVersion:Int?=null
        // Parsed catalog snapshot kept in memory: refresh used to decrypt,
        // inflate and JSON-parse the whole catalog three times (formats,
        // apps, text routes) plus on every tab entry. Invalidated whenever
        // a new catalog is committed or a download finishes.
        @Volatile var cachedRecord:JSONObject?=null
        @Volatile var recordCached:Boolean=false
        @Volatile var cachedDisplayVersion:String?=null
        @Volatile var versionCached:Boolean=false
        fun rememberVersion(record:JSONObject?) {
            cachedVersion=record?.optInt("catalogVersion",0)?:0
            // Records stored by older builds/servers may carry the long
            // internal revision in displayVersion; it is never shown.
            cachedDisplayVersion=catalogDisplayVersionOrNull(
                record?.optString("displayVersion"),cachedVersion)
            versionCached=true
        }
    }
    @Volatile var lastTransferResumable:Boolean=false
        private set
    private val placeholder by lazy { Bitmap.createBitmap(1,1,Bitmap.Config.ARGB_8888) }
    // Only a lightweight version check, not a full catalog download.
    private val versionCheckMillis=15*60_000L

    private fun digest(data:ByteArray):String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    // New icons are immutable and content-addressed. In-place writes to icon-ID
    // paths could invalidate the old snapshot if a download is cancelled.
    private fun iconCacheKey(checksum:String):String="icon-"+checksum.take(56)

    /** Drop the in-memory parsed snapshot; next read hits the vault. */
    fun invalidateCachedSnapshot() {
        cachedRecord=null
        recordCached=false
    }

    private fun stored():JSONObject? {
        if(recordCached)return cachedRecord
        val record=try {
            vault.read("catalog")?.toString(Charsets.UTF_8)?.let(::JSONObject)
                .also { if(it!=null) rememberVersion(it) }
        }catch (_:OutOfMemoryError){null} // degrade to "no cache", never crash
         catch (_:Exception){null}
        cachedRecord=record
        recordCached=true
        return record
    }

    private fun image(bytes:ByteArray):Bitmap? {
        if(!ServerVpnIconPolicy.isPng(bytes))return null
        // Read dimensions without allocating pixels: a tiny PNG can expand
        // into a dangerously large bitmap on a low-memory Android device.
        val bounds=BitmapFactory.Options().apply { inJustDecodeBounds=true }
        BitmapFactory.decodeByteArray(bytes,0,bytes.size,bounds)
        if(bounds.outWidth<=0 || bounds.outHeight<=0)return null
        val options=BitmapFactory.Options().apply {
            inScaled=false
            inSampleSize=ServerVpnIconPolicy.sampleSize(bounds.outWidth,bounds.outHeight)
        }
        return BitmapFactory.decodeByteArray(bytes,0,bytes.size,options)
            ?.takeIf { it.width>0 && it.height>0 }
    }

    private fun validImage(bytes:ByteArray):Boolean {
        if(!ServerVpnIconPolicy.isPng(bytes))return false
        val bounds=BitmapFactory.Options().apply {inJustDecodeBounds=true}
        BitmapFactory.decodeByteArray(bytes,0,bytes.size,bounds)
        return bounds.outWidth>0 && bounds.outHeight>0
    }

    /**
     * With [verifyIcons] the whole icon set is read, hash-checked and
     * dimension-validated (download/differential path, where completeness
     * decides what the server may skip). For painting the cached list the
     * icons were already verified when downloaded, so they are validated
     * lazily by each app's iconLoader (hash + PNG) with a placeholder
     * fallback instead of decrypting ~202 icons before the list shows.
     */
    private fun verifiedApps(record:JSONObject?,verifyIcons:Boolean=true):List<ServerVpnApp> {
        if(record==null || record.optInt("catalogVersion",0)<1)return emptyList()
        val array=record.optJSONArray("apps")?:return emptyList()
        if(array.length() !in 1..com.ghostdeveloper.spdecode.NativeProfileRules.l(1))return emptyList()
        val seen=mutableSetOf<String>()
        val apps=ArrayList<ServerVpnApp>(array.length())
        for(index in 0 until array.length()) {
            val app=array.optJSONObject(index)?:return emptyList()
            val id=app.optString("id")
            val name=app.optString("name")
            val checksum=app.optString("iconSha256")
            if(!id.matches(Regex("[a-z0-9-]+")) || id.length>com.ghostdeveloper.spdecode.NativeProfileRules.l(15) || !seen.add(id) ||
                name.isBlank() || name.length>com.ghostdeveloper.spdecode.NativeProfileRules.l(14) ||
                !checksum.matches(Regex("[0-9a-f]{64}"))) return emptyList()
            // Read new content-addressed entries; retain compatibility with
            // pre-migration encrypted caches using the former icon-ID key.
            if(verifyIcons) {
                val bytes=(vault.read(iconCacheKey(checksum))
                    ?.takeIf { digest(it)==checksum }
                    ?:vault.read("icon-$id")?.takeIf { digest(it)==checksum })
                    ?:return emptyList()
                if(!validImage(bytes))return emptyList()
            }
            val revision=if(app.has("methodRevision")) {
                val raw=app.opt("methodRevision")
                if(raw !is Number || raw.toDouble()!=raw.toInt().toDouble() ||
                    raw.toInt() !in 0..com.ghostdeveloper.spdecode.NativeProfileRules.l(16))return emptyList()
                raw.toInt()
            }else 0
            val maintenance=if(app.has("maintenance")) {
                val raw=app.opt("maintenance")
                if(raw !is Boolean)return emptyList()
                raw
            }else false
            // Strict like maintenance: a present partial flag must be a
            // boolean; catalogs predating the field simply omit it.
            val partial=if(app.has("partial")) {
                val raw=app.opt("partial")
                if(raw !is Boolean)return emptyList()
                raw
            }else false
            apps.add(ServerVpnApp(id,name,placeholder,
                app.optBoolean("decodeEnabled",false) && !maintenance,revision,maintenance,
                partial,
                iconLoader={val data=vault.read(iconCacheKey(checksum))?:vault.read("icon-$id")
                    data?.takeIf{digest(it)==checksum}?.let(::image)}))
        }
        return apps
    }

    /** A strict, read-only catalogue: never accept executable routes or arbitrary URLs. */
    internal fun validateFormats(record:JSONObject?):List<AndroidDecoderCatalog.Format> {
        require(record!=null && record.optInt("formatsSchemaVersion",-1)==1)
        val detection=record.getJSONObject("formatDetection")
        require(detection.getString("rule")=="longest-filename-suffix" &&
            detection.getBoolean("caseInsensitive") &&
            detection.getString("separator")==".")
        val array=record.getJSONArray("formats")
        require(array.length() in 1..com.ghostdeveloper.spdecode.NativeProfileRules.l(2) && record.getInt("formatCount")==array.length())
        val formats=ArrayList<AndroidDecoderCatalog.Format>(array.length())
        val seen=HashSet<String>()
        val supportedFields=setOf("password","hwid","publicKey","recipientKey")
        val keys=setOf("suffix","name","kind","offlineSupported","cloudSupported","credentialFields")
        var last:String?=null
        for(i in 0 until array.length()) {
            val entry=array.getJSONObject(i)
            require(entry.keys().asSequence().toSet()==keys)
            val suffix=entry.getString("suffix")
            val name=entry.getString("name")
            require(suffix.length<=com.ghostdeveloper.spdecode.NativeProfileRules.l(5) && suffix.matches(Regex("^[\\p{L}\\p{N}_.-]+$")) &&
                suffix==suffix.lowercase(java.util.Locale.ROOT) && seen.add(suffix))
            require(name.isNotBlank() && name==name.trim() && name.length<=com.ghostdeveloper.spdecode.NativeProfileRules.l(6))
            require(entry.getString("kind")=="file" &&
                entry.getBoolean("cloudSupported"))
            entry.getBoolean("offlineSupported")
            val credentials=entry.getJSONArray("credentialFields")
            require(credentials.length()<=com.ghostdeveloper.spdecode.NativeProfileRules.l(9))
            val credentialNames=(0 until credentials.length()).map { j ->
                credentials.getString(j)
            }
            require(credentialNames.toSet().size==credentialNames.size &&
                credentialNames.all { it in supportedFields })
            if(last!=null) require(last.length>suffix.length ||
                (last.length==suffix.length && last<suffix))
            last=suffix
            // The server never chooses a local native engine. All remote
            // entries use the already allowlisted Cloud format route.
            formats.add(AndroidDecoderCatalog.Format(suffix,name,"cloud_server_only",
                false,"C8",cloudSupported=true,credentialFields=credentialNames.toSet()))
        }
        return formats
    }

    /** Public text/cloud-import declarations only; never accept routes or URLs. */
    internal fun validateTextFormats(record:JSONObject?):List<CloudTextRoute> {
        if(record?.has("textSchemaVersion")!=true)return emptyList() // old VPS snapshot
        require(record.optInt("textSchemaVersion",-1)==1)
        val array=record.getJSONArray("textFormats")
        require(array.length() in 1..com.ghostdeveloper.spdecode.NativeProfileRules.l(3) && record.getInt("textCount")==array.length())
        val seen=HashSet<String>()
        val routes=ArrayList<CloudTextRoute>(array.length())
        val keys=setOf("prefix","name","suffix","kind")
        for(index in 0 until array.length()){
            val entry=array.getJSONObject(index)
            require(entry.keys().asSequence().toSet()==keys)
            val prefix=entry.getString("prefix")
            val name=entry.getString("name")
            val suffix=entry.getString("suffix")
            val kind=entry.getString("kind")
            // Prefix syntax: no relative paths, dot segments, URLs or
            // arbitrarily executable routes. Widened after CAT 160 to also
            // accept vendor markers with a double colon and/or underscore
            // (MKCONFIG::, XTUN::, SIBOVPN_SV1/2/3::): shipped APKs up to
            // 1.1.47 rejected those and discarded the WHOLE catalog, so the
            // server removed them and must NOT re-register them until this
            // widened validator is widespread (server contract test
            // text-format-android-contract keeps guarding shipped APKs).
            require(prefix.length in 4..com.ghostdeveloper.spdecode.NativeProfileRules.l(7) &&
                !prefix.startsWith("http://",ignoreCase=true) &&
                !prefix.startsWith("https://",ignoreCase=true) &&
                prefix.matches(Regex("""^(?:[A-Za-z0-9][A-Za-z0-9_-]{1,62}://[A-Za-z0-9/_-]*|[A-Za-z0-9][A-Za-z0-9_-]{1,62}::?|[A-Za-z0-9][A-Za-z0-9_-]{1,62}\.)$""")) &&
                seen.add(prefix.lowercase(java.util.Locale.ROOT)))
            require(name.length in 1..com.ghostdeveloper.spdecode.NativeProfileRules.l(14) && name==name.trim())
            require(suffix.length<=com.ghostdeveloper.spdecode.NativeProfileRules.l(8) && suffix.matches(Regex("^[a-z0-9_-]+$")))
            require(kind=="text" || kind=="cloud")
            routes.add(CloudTextRoute(prefix,name,suffix,kind))
        }
        // Separate additive metadata keeps older clients' text validation intact.
        // Unknown online references are SKIPPED, never fatal: CAT 118 added a
        // third entry (OneSSH https) and every shipped APK discarded the whole
        // catalog download because this block used to require() an exact
        // two-entry HTTP Custom allowlist. Only allowlisted prefix/suffix pairs
        // become routes; anything else is ignored so a future server addition
        // cannot break catalog downloads again.
        if(record.optInt("onlineReferencesSchemaVersion",-1)==1) {
            val online=record.optJSONArray("onlineReferenceFormats")
            if(online!=null && online.length() in 0..com.ghostdeveloper.spdecode.NativeProfileRules.l(4) &&
                record.optInt("onlineReferenceCount",-1)==online.length()) {
                val allowed=HttpCustomCloudReference.prefixes.associateWith{"hc"}+
                    (Q3.d(50,13,236,199,165,207,59,28,49,29,255,218,170,195,99,69,47,26,251,207,232,139,97,87,109,2,175) to "onessh")
                for(index in 0 until online.length()) {
                    val entry=online.optJSONObject(index)?:continue
                    if(entry.keys().asSequence().toSet()!=keys)continue
                    val prefix=entry.optString("prefix")
                    val suffix=allowed[prefix]?:continue
                    if(entry.optString("kind")!="cloud" ||
                        entry.optString("suffix")!=suffix)continue
                    val name=entry.optString("name")
                    if(name.length !in 1..com.ghostdeveloper.spdecode.NativeProfileRules.l(14) || name!=name.trim())continue
                    if(!seen.add(prefix))continue
                    routes.add(CloudTextRoute(prefix,name,suffix,"cloud"))
                }
            }
        }
        return routes
    }

    suspend fun cachedTextFormats():List<CloudTextRoute> =
        withContext(Dispatchers.IO) {
            try { validateTextFormats(stored()) }catch(_:Exception){emptyList()}
        }

    private fun verifiedFormats(record:JSONObject?):List<AndroidDecoderCatalog.Format> =
        try { validateFormats(record) } catch (_:Exception) { emptyList() }

    /** Encrypted snapshot only. Never fetch automatically when sync is disabled. */
    suspend fun cachedFormats():List<AndroidDecoderCatalog.Format> =
        withContext(Dispatchers.IO) { verifiedFormats(stored()) }

    /** Optional catalog capabilities; only server-built ready artifacts enable saving. */
    suspend fun cachedCompatibleExportSuffixes():Set<String> =
        withContext(Dispatchers.IO) {
            try { CompatibleExportCatalog.parse(stored()?.optJSONObject("compatibleExports")).suffixes }
            catch (_:Exception) { emptySet() }
        }

    fun hasCachedFormats():Boolean = verifiedFormats(stored()).isNotEmpty()

    suspend fun cached():List<ServerVpnApp> = withContext(Dispatchers.IO) {
        verifiedApps(stored(),verifyIcons=false).also { apps ->
            newBadges.observeCatalog(apps.map { it.id }.toSet())
            newBadges.observeMethods(apps.associate { it.id to it.methodRevision })
        }
    }

    /**
     * Single-refresh snapshot: one stored() read serves formats, text
     * routes and apps. [onRoutes] fires with the supported file/text
     * routes before the app list is built, so they paint first.
     */
    suspend fun cachedSnapshot(
        onRoutes:(List<AndroidDecoderCatalog.Format>,List<CloudTextRoute>)->Unit,
    ):List<ServerVpnApp> = withContext(Dispatchers.IO) {
        val record=stored()
        onRoutes(verifiedFormats(record),
            try { validateTextFormats(record) }catch(_:Exception){emptyList()})
        verifiedApps(record,verifyIcons=false).also { apps ->
            newBadges.observeCatalog(apps.map { it.id }.toSet())
            newBadges.observeMethods(apps.associate { it.id to it.methodRevision })
        }
    }

    fun currentVersion():Int {
        if(versionCached) return cachedVersion?:0
        return stored()?.optInt("catalogVersion",0)?:0
    }
    fun displayVersion():String? {
        if(versionCached) return cachedDisplayVersion
        stored()
        return cachedDisplayVersion
    }
    suspend fun discardDownload()=mutex.withLock {withContext(Dispatchers.IO){vault.pruneDownloadCache(discard=true)}}

    /** VPS-only hint; verified HTTPS metadata and encrypted cache are authoritative. */
    suspend fun refreshIfDue(force:Boolean=false,announcedVersion:Int=0,
        onProgress:((Int)->Unit)?=null,
        onTransfer:((Long,Long)->Unit)?=null,
        useChunks:Boolean?=null):List<ServerVpnApp> = mutex.withLock {
        withContext(Dispatchers.IO) {
            val previous=stored()
            val available=verifiedApps(previous)
            val cachedFormats=verifiedFormats(previous)
            // Establish the previous verified catalog as the local baseline before
            // incorporating newly published entries (also from background sync).
            newBadges.observeCatalog(available.map { it.id }.toSet())
            newBadges.observeMethods(available.associate { it.id to it.methodRevision })
            val now=System.currentTimeMillis()
            val last=previous?.optLong("checkedAtMillis",0L)?:0L
            val previousVersion=previous?.optInt("catalogVersion",0)?:0
            val recipientMetadata=cachedFormats.firstOrNull{it.suffix=="npvs"}
                ?.credentialFields?.contains("recipientKey")==true
            val completeCache=available.isNotEmpty() &&
                available.size==(previous?.optJSONArray("apps")?.length()?:0)
            val urgent=announcedVersion>previousVersion || !recipientMetadata || !completeCache
            if(!force && !urgent && available.isNotEmpty() && cachedFormats.isNotEmpty() && last>0 && now>=last &&
                now-last<versionCheckMillis) return@withContext available
            try {
                // ONE differential op-10 request is the normal route:
                // knownVersion=0 forces fresh availability/method metadata
                // (an exact knownVersion match answers "unchanged" and the
                // old copy's enabled/maintenance flags would keep serving),
                // while knownIconSha256 declares every icon actually held
                // hash-verified in the vault, so only missing icons travel.
                val knownIconSha256=(previous?.optJSONArray("apps")?.let { apps ->
                    (0 until apps.length()).mapNotNull { index ->
                        val entry=apps.optJSONObject(index) ?: return@mapNotNull null
                        val checksum=entry.optString("iconSha256")
                            .takeIf { it.matches(Regex("[0-9a-f]{64}")) }
                            ?: return@mapNotNull null
                        val id=entry.optString("id")
                        val held=vault.read(iconCacheKey(checksum))
                            ?: id.takeIf { it.matches(Regex("[a-z0-9-]{1,48}")) }
                                ?.let { vault.read("icon-$it") }
                        checksum.takeIf { held!=null && digest(held)==checksum }
                    }.distinct().take(500)
                }?:emptyList())
                // Chunked snapshot (~one request per icon) is compatibility
                // fallback only: explicit user choice, or op-10 failing with
                // a route/server error. Auth/integrity failures fail closed
                // on both routes and never fall back.
                var chunked=CatalogSyncPolicy.useChunks(useChunks,
                    downloadPreferences.getBoolean("download-by-chunks",false))
                var downloader:CatalogSnapshotDownload?=null
                suspend fun fetchChunked():JSONObject {
                    val snapshot=CatalogSnapshotDownload(client,vault)
                    downloader=snapshot
                    return snapshot.download(previousVersion,onTransfer)
                }
                val remote=try {
                    if(chunked)fetchChunked()
                    else client.serverVpnCatalog(0,onTransfer,knownIconSha256)
                }catch(error:CloudDecodeClient.Failure) {
                    if(!CatalogSyncPolicy.routeFallbackEligible(error.code,error.httpStatus))
                        throw error
                    if(chunked) {
                        chunked=false;downloader=null
                        client.serverVpnCatalog(0,onTransfer,knownIconSha256)
                    } else {
                        chunked=true
                        try { fetchChunked() }
                        catch(cancelled:CancellationException) { throw cancelled }
                        catch(_:Exception) { throw error }
                    }
                }
                lastTransferResumable=chunked
                currentCoroutineContext().ensureActive()
                if(remote.optBoolean("unchanged",false)) {
                    // Fresh availability was requested (knownVersion=0 /
                    // snapshot manifest); "unchanged" would re-serve the
                    // old copy, so it is never accepted as a refresh.
                    throw IllegalStateException("Catalog availability not refreshed")
                }
                val remoteVersion=remote.optInt("catalogVersion",0)
                if(remoteVersion<1 || remoteVersion<previousVersion)
                    throw IllegalStateException("Catalog rollback")
                // Reject an incomplete format snapshot before touching the encrypted cache.
                val remoteFormats=validateFormats(remote)
                require(remoteFormats.isNotEmpty())
                CompatibleExportCatalog.parse(remote.optJSONObject("compatibleExports"))
                val remoteTexts=validateTextFormats(remote)
                require(!remote.has("textSchemaVersion") || remoteTexts.isNotEmpty())
                val array=remote.optJSONArray("apps")?:throw IllegalStateException("Missing app list")
                if(array.length() !in 1..500)throw IllegalStateException("Invalid app count")
                val bundle=remote.optJSONObject("iconBundle")
                require(chunked || bundle!=null) { "Catalog bundle required" }
                val icons=bundle?.getJSONArray("icons")?:JSONArray()
                // Partial (differential) bundles are valid: count is the icons
                // actually sent, totalCount (when present) the full catalog.
                // Every app must still resolve below to a bundled icon or a
                // hash-verified vault icon, so a short bundle cannot smuggle
                // in an unverified or missing image.
                if(bundle!=null)require(bundle.getInt("version")==1 &&
                    bundle.getInt("count")==icons.length() &&
                    icons.length()<=array.length() &&
                    (!bundle.has("totalCount") || bundle.getInt("totalCount")==array.length()))
                val bundled=HashMap<String,JSONObject>()
                for(index in 0 until icons.length()) {
                    val icon=icons.getJSONObject(index)
                    val id=icon.getString("id")
                    require(id.matches(Regex("[a-z0-9-]{1,48}")) && bundled.put(id,icon)==null)
                }
                val candidates=ArrayList<Pair<String,ByteArray>>()
                val seen=mutableSetOf<String>()
                for(i in 0 until array.length()) {
                    val entry=array.optJSONObject(i)?:throw IllegalStateException("Invalid entry")
                    val id=entry.optString("id")
                    val name=entry.optString("name")
                    val checksum=entry.optString("iconSha256")
                    if(!id.matches(Regex("[a-z0-9-]{1,48}")) || !seen.add(id) ||
                        name.isBlank() || name.length>80 ||
                        !checksum.matches(Regex("[0-9a-f]{64}")) ||
                        entry.optString("iconMimeType")!="image/png")
                        throw IllegalStateException("Invalid app metadata")
                    val cacheKey=iconCacheKey(checksum)
                    var bytes=vault.read(cacheKey)
                    val response=bundled[id]
                    if(response!=null && (response.optString("sha256")!=checksum || response.optString("mimeType")!="image/png"))
                        throw IllegalStateException("Icon metadata mismatch")
                    if(bytes==null || digest(bytes)!=checksum || !validImage(bytes)) {
                        // An older installation may still keep its valid icon
                        // under the original ID-keyed encrypted cache path.
                        bytes=vault.read("icon-$id")
                        if(bytes==null || digest(bytes)!=checksum || !validImage(bytes)) {
                            require(response!=null) { "Missing verified snapshot icon" }
                            if(response.optString("id")!=id || response.optString("sha256")!=checksum ||
                                response.optString("mimeType")!="image/png")
                                throw IllegalStateException("Icon metadata mismatch")
                            val base64=response.getString("contentBase64")
                            bytes=Base64.decode(base64,Base64.NO_WRAP)
                            if(Base64.encodeToString(bytes,Base64.NO_WRAP)!=base64 ||
                                digest(bytes)!=checksum || !validImage(bytes))
                                throw IllegalStateException("Icon digest mismatch")
                            // Only publish under the immutable checksum name.
                            candidates.add(cacheKey to bytes)
                        }
                    }
                    // Percentage of catalog app records and hash-verified icons
                    // processed, not a fake HTTP byte-level download progress.
                    onProgress?.invoke(minOf(99,(i+1)*100/array.length()))
                }
                require(bundled.keys.all { it in seen }) { "Bundled icon for unknown app" }
                // Cancellation must never activate a partially validated catalog.
                // Content-addressed icons preserve every previous snapshot's
                // referenced icon digest even if the operation is cancelled.
                currentCoroutineContext().ensureActive()
                for((id,data) in candidates) {
                    currentCoroutineContext().ensureActive()
                    vault.write(id,data)
                }
                val fresh=JSONObject()
                    .put("catalogVersion",remoteVersion)
                    .put("checkedAtMillis",now)
                    .put("apps",array)
                    .put("formatsSchemaVersion",remote.getInt("formatsSchemaVersion"))
                    .put("formatCount",remote.getInt("formatCount"))
                    .put("formatDetection",remote.getJSONObject("formatDetection"))
                    .put("formats",remote.getJSONArray("formats"))
                // Only a plausible short edition is persisted; a bogus or
                // internal-revision label is dropped, never fatal and
                // never stored where a later card could display it.
                catalogDisplayVersionOrNull(
                    remote.optString("displayVersion"),remoteVersion)
                    ?.let { fresh.put("displayVersion",it) }
                if(remote.has("snapshotId"))fresh.put("snapshotId",remote.getString("snapshotId"))
                if(remote.has("compatibleExports"))fresh.put(
                    "compatibleExports",remote.getJSONObject("compatibleExports"))
                if(remote.has("textSchemaVersion")) fresh
                    .put("textSchemaVersion",remote.getInt("textSchemaVersion"))
                    .put("textCount",remote.getInt("textCount"))
                    .put("textFormats",remote.getJSONArray("textFormats"))
                if(remote.has("onlineReferencesSchemaVersion")) fresh
                    .put("onlineReferencesSchemaVersion",remote.getInt("onlineReferencesSchemaVersion"))
                    .put("onlineReferenceCount",remote.getInt("onlineReferenceCount"))
                    .put("onlineReferenceFormats",remote.getJSONArray("onlineReferenceFormats"))
                currentCoroutineContext().ensureActive()
                if (!CloudLegalConsent.accepted(app)) throw CancellationException("Catalog consent revoked")
                vault.write("catalog",fresh.toString().toByteArray(Charsets.UTF_8))
                rememberVersion(fresh)
                cachedRecord=fresh
                recordCached=true
                downloader?.committed()
                onProgress?.invoke(100)
                verifiedApps(fresh).ifEmpty { throw IllegalStateException("Fresh catalog failed verification") }.also { apps ->
                    newBadges.observeCatalog(apps.map { it.id }.toSet())
            newBadges.observeMethods(apps.associate { it.id to it.methodRevision })
                }
            }catch(error:CancellationException){throw error}
             catch(error:Exception){if(force)throw error else available}
        }
    }
}
