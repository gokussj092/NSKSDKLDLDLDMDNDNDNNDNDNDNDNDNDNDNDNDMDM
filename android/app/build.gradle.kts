import java.io.File
import java.net.URI
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.kapt")
}

// Phase S: isolate source-controlled decoder material from packaged assets.
// A random build-local AES-GCM wrapper prevents plaintext JSON extraction by
// unzipping the APK. Its runtime key is compiled into the APK and is recoverable
// by reverse engineering: this is hardening, NOT absolute confidentiality.
val vaultNames = setOf(
    "embedded_kotlin_profiles.json",
    "flex_f_profiles.json",
    "generic_b_profiles.json",
    "hc_source_keys.json",
    "http_tweak_source_tables.json",
    "legacy_epro_npv2_keys.json",
    "npvs_v5_tables.b85",
    "nur_tunnel_server_endpoint.json",
    "npv_whitebox.bin", // generated before Gradle when available
    "renz_d_profiles.json",
    "ultra_c_profiles.json",
)
val vaultOriginalAssets = layout.projectDirectory.dir("src/main/assets")
val vaultPackagedAssets = layout.buildDirectory.dir("generated/spdecode-vault/assets")
val vaultGeneratedKotlin = layout.buildDirectory.dir("generated/spdecode-vault/kotlin")
val prepareSecureAssetVault = tasks.register("prepareSecureAssetVault") {
    inputs.dir(vaultOriginalAssets)
    outputs.dir(vaultPackagedAssets)
    outputs.dir(vaultGeneratedKotlin)
    doLast {
        val source = vaultOriginalAssets.asFile
        val destination = vaultPackagedAssets.get().asFile
        val codeRoot = vaultGeneratedKotlin.get().asFile
        require(source.isDirectory) { "Decoder asset sources missing" }
        destination.deleteRecursively()
        codeRoot.deleteRecursively()
        destination.mkdirs()
        val random = SecureRandom()
        val key = ByteArray(32).also(random::nextBytes)
        val share = ByteArray(32).also(random::nextBytes)
        val other = ByteArray(32) { i -> (key[i].toInt() xor share[i].toInt()).toByte() }
        try {
            source.walkTopDown().filter { it.isFile }.forEach { input ->
                val relative = input.relativeTo(source).invariantSeparatorsPath
                // The bundled catalog is encrypted separately (prepareCatalogVault)
                // for Cloud and legacy; never package it in clear here.
                if (relative == "decoder_catalog.json") return@forEach
                val isProtected = relative in vaultNames
                val output = File(destination, if (isProtected) "$relative.spv" else relative)
                output.parentFile.mkdirs()
                if (!isProtected) {
                    input.copyTo(output, overwrite = true)
                } else {
                    val nonce = ByteArray(12).also(random::nextBytes)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(
                        Cipher.ENCRYPT_MODE,
                        SecretKeySpec(key, "AES"),
                        GCMParameterSpec(128, nonce),
                    )
                    cipher.updateAAD("spdecode:s1:$relative".toByteArray(Charsets.UTF_8))
                    output.writeBytes(
                        "SPV1".toByteArray(Charsets.US_ASCII) +
                            nonce + cipher.doFinal(input.readBytes())
                    )
                }
            }
            val required = vaultNames - "npv_whitebox.bin"
            require(required.all { File(destination, "$it.spv").isFile }) {
                "Missing secure vault source material"
            }
            require(vaultNames.none { File(destination, it).exists() }) {
                "Plaintext protected asset was packaged"
            }
            require(!File(destination, "decoder_catalog.json").exists()) {
                "Plaintext decoder catalog was packaged"
            }
            val keyFile = File(
                codeRoot,
                "com/ghostdeveloper/spdecode/parity/VaultBuildKey.kt",
            )
            keyFile.parentFile.mkdirs()
            val first = share.joinToString(",") { (it.toInt() and 255).toString() }
            val second = other.joinToString(",") { (it.toInt() and 255).toString() }
            keyFile.writeText(
                """package com.ghostdeveloper.spdecode.parity

internal object VaultBuildKey {
    // Generated per build; these bytes are still extractable from the APK.
    internal fun material(): ByteArray {
        val a = intArrayOf($first)
        val b = intArrayOf($second)
        return ByteArray(32) { i -> (a[i] xor b[i]).toByte() }
    }
}
""",
                Charsets.UTF_8,
            )
        } finally {
            key.fill(0)
            share.fill(0)
            other.fill(0)
        }
    }
}

// Bundled decoder catalog: encrypted at build time for BOTH Cloud
// (APK/AAB) and legacy, packaged only as opaque asset a7c1.bin and
// decrypted in memory by parity/Q7.kt. Per-build random AES-256-GCM key
// split into two generated shares; recoverable by reverse engineering,
// so this is hardening against plaintext extraction, not secrecy.
val catalogVaultAssets = layout.buildDirectory.dir("generated/catalog-vault/assets")
val catalogVaultKotlin = layout.buildDirectory.dir("generated/catalog-vault/kotlin")
val prepareCatalogVault = tasks.register("prepareCatalogVault") {
    val catalogSource = layout.projectDirectory.file("src/main/assets/decoder_catalog.json")
    inputs.file(catalogSource)
    outputs.dir(catalogVaultAssets)
    outputs.dir(catalogVaultKotlin)
    doLast {
        val destination = catalogVaultAssets.get().asFile
        val codeRoot = catalogVaultKotlin.get().asFile
        destination.deleteRecursively()
        codeRoot.deleteRecursively()
        destination.mkdirs()
        val random = SecureRandom()
        val key = ByteArray(32).also(random::nextBytes)
        val share = ByteArray(32).also(random::nextBytes)
        val other = ByteArray(32) { i -> (key[i].toInt() xor share[i].toInt()).toByte() }
        try {
            val nonce = ByteArray(12).also(random::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, nonce))
            cipher.updateAAD("spdecode:c1:catalog".toByteArray(Charsets.UTF_8))
            File(destination, "a7c1.bin").writeBytes(
                "SPV1".toByteArray(Charsets.US_ASCII) + nonce +
                    cipher.doFinal(catalogSource.asFile.readBytes()))
            require(!File(destination, "decoder_catalog.json").exists()) {
                "Plaintext decoder catalog was packaged"
            }
            val keyFile = File(codeRoot,
                "com/ghostdeveloper/spdecode/parity/Q7k.kt")
            keyFile.parentFile.mkdirs()
            val first = share.joinToString(",") { (it.toInt() and 255).toString() }
            val second = other.joinToString(",") { (it.toInt() and 255).toString() }
            keyFile.writeText(
                """package com.ghostdeveloper.spdecode.parity

internal object Q7k {
    // Generated per build; these bytes are still extractable from the APK.
    internal fun material(): ByteArray {
        val a = intArrayOf($first)
        val b = intArrayOf($second)
        return ByteArray(32) { i -> (a[i] xor b[i]).toByte() }
    }
}
""",
                Charsets.UTF_8,
            )
        } finally {
            key.fill(0)
            share.fill(0)
            other.fill(0)
        }
    }
}

val cloudOrigin=providers.environmentVariable("SPDECODE_CLOUD_API_BASE_URL").orNull.orEmpty().trim()
val enableCloud=cloudOrigin.isNotEmpty()
val nativeOffline=providers.environmentVariable("SPDECODE_OFFLINE_NATIVE").orNull=="true"
// Opt-in SDK preparation. Regular builds and Offline contain no ad SDK.
val enableAdMobAds=providers.gradleProperty("spdecodeAdMobAds").orNull=="true"
val admobAppId=providers.environmentVariable("SPDECODE_ADMOB_APP_ID").orNull.orEmpty().trim()
val admobBannerId=providers.environmentVariable("SPDECODE_ADMOB_BANNER_ID").orNull.orEmpty().trim()
val admobInterstitialId=providers.environmentVariable("SPDECODE_ADMOB_INTERSTITIAL_ID").orNull.orEmpty().trim()
if(enableAdMobAds) {
    require(admobAppId.matches(Regex("ca-app-pub-[0-9]{16}~[0-9]{10}"))) {
        "AdMob app ID missing or invalid; ads may not start without a configured CMP"
    }
    require(admobBannerId.matches(Regex("ca-app-pub-[0-9]{16}/[0-9]{10}"))) {
        "AdMob banner ID missing or invalid"
    }
}
require(admobInterstitialId.isEmpty() || admobInterstitialId.matches(Regex("ca-app-pub-[0-9]{16}/[0-9]{10}"))) {
    "AdMob interstitial ID invalid"
}
require(!enableAdMobAds || (enableCloud && !nativeOffline)) { "AdMob Ads is Online-only" }
require(!nativeOffline || !enableCloud) { "Offline must not configure a Cloud origin" }
// Play In-App Updates is an AAB-only compile-time feature, not a runtime switch.
// Ordinary signed APKs (Telegram), legacy builds and ownership proofs omit it.
val enablePlayAab=providers.gradleProperty("spdecodePlayAab").orNull=="true"
// AAB remains a Play distribution when the optional updater is isolated for Android 17 checks.
val enablePlayUpdates=enablePlayAab && providers.gradleProperty("spdecodePlayUpdates").orNull!="false"
// Opt-in verification build (-PspdecodeDebugSuffix=true): same release/R8
// build signed with the permanent key, but applicationId ends in .debug and
// versionName ends in -debug so it installs alongside the Play version.
// Never used for Play AABs or Offline; normal builds are unchanged.
val debugSuffixBuild=providers.gradleProperty("spdecodeDebugSuffix").orNull=="true"
require(!debugSuffixBuild || !enablePlayAab) { "Debug-suffix verification APK must not be a Play AAB" }
require(!debugSuffixBuild || !nativeOffline) { "Debug-suffix verification APK is Online-only" }
require(!nativeOffline || !enablePlayAab) { "Standalone Offline APK must not include Play AAB updates" }
require(!enablePlayAab || enableCloud) {
    "Play update AAB requires a Cloud build"
}
if(enableCloud) {
    val parsed=URI(cloudOrigin)
    require(parsed.scheme=="https" &&
        parsed.rawUserInfo==null && parsed.port==-1 &&
        parsed.rawQuery==null && parsed.rawFragment==null &&
        parsed.path.orEmpty().isEmpty() &&
        parsed.host!=null && parsed.host.contains(".") &&
        parsed.host.all { it.isLetterOrDigit() || it=='.' || it=='-' } &&
        !parsed.host.matches(Regex("[0-9.]+")) &&
        !parsed.host.endsWith(".local",ignoreCase=true)) {
        "SPDECODE_CLOUD_API_BASE_URL must be an HTTPS domain origin, without paths or credentials"
    }
    require(cloudOrigin == "https://" + parsed.host) {
        "Use the normalized exact Cloud HTTPS origin only"
    }
}
if(providers.environmentVariable("SPDECODE_CLOUD_RELEASE").orNull=="true") {
    require(enableCloud) { "Production Cloud requires SPDECODE_CLOUD_API_BASE_URL" }
}
// Distribution must never accidentally package historical local engines.
gradle.taskGraph.whenReady {
    val distributesRelease=allTasks.any { it.project==project &&
        it.name in setOf("assembleRelease","packageRelease","bundleRelease") }
    val hasPlayBundle=allTasks.any { it.project==project && it.name=="bundleRelease" }
    if(hasPlayBundle) require(enablePlayAab) {
        "Every release AAB must enable -PspdecodePlayAab=true and be built separately"
    }
    if(enablePlayAab) {
        require(hasPlayBundle &&
            allTasks.none { it.project==project &&
                it.name in setOf("assembleRelease","packageRelease") }) {
            "Play AAB must be built separately: -PspdecodePlayAab=true :app:bundleRelease"
        }
    }
    if(distributesRelease) {
        require(enableCloud || nativeOffline) { "Release distribution requires Cloud or standalone native Offline" }
    }
}
// C5 Cloud build compiles a STRICT allowlisted copy of client-only sources.
// Original decoders remain in git for legacy regression and the server, but
// are not a Kotlin/Java input and cannot be recovered from a Cloud APK.
val cloudSourceRoot = layout.buildDirectory.dir("generated/c5-client/java")
val cloudAssetRoot = layout.buildDirectory.dir("generated/c5-client/assets")
// Preserve the nine frozen C0 UI files. Cloud builds patch only a generated
// copy of Settings.
val settingsRelativePath = "com/ghostdeveloper/spdecode/FunctionalSettingsPanel.kt"
val settingsSource = layout.projectDirectory.file("src/main/java/$settingsRelativePath")
val settingsRoot = layout.buildDirectory.dir("generated/c5-settings/java")
val prepareSettingsSource = tasks.register("prepareSettingsSource") {
    inputs.file(settingsSource)
    outputs.dir(settingsRoot)
    doLast {
        val original = settingsSource.asFile.readText(Charsets.UTF_8)
        val anchor = "        // Settings additions injected here by the Android Gradle task."
        require(original.indexOf(anchor) >= 0 &&
            original.indexOf(anchor) == original.lastIndexOf(anchor)) {
            "Settings injection anchor absent or ambiguous; do not ship a build"
        }
        val source = original.replace(anchor,
            "        com.ghostdeveloper.spdecode.cloud.DonationSettingsCard()\n" +
            "        com.ghostdeveloper.spdecode.cloud.NpvsIdentitySettings()\n" +
            "        com.ghostdeveloper.spdecode.cloud.PrivateScreenSettings()\n" + anchor)
        val output = settingsRoot.get().file(settingsRelativePath).asFile
        output.parentFile.mkdirs()
        output.writeText(source, Charsets.UTF_8)
    }
}
// C0 UI sources remain byte-for-byte unchanged; only Cloud builds receive
// generated copies with the minimal safe-preview/history-export behavior.
val cloudHistoryUiRoot = layout.buildDirectory.dir("generated/cloud-history-ui/java")
val prepareCloudHistoryUiSource = tasks.register("prepareCloudHistoryUiSource") {
    val originalRoot = layout.projectDirectory.dir("src/main/java/com/ghostdeveloper/spdecode")
    inputs.files(originalRoot.file("SpDecodeApp.kt"), originalRoot.file("MainActivity.kt"))
    inputs.property("spdecodePlayAab",enablePlayAab)
    outputs.dir(cloudHistoryUiRoot)
    doLast {
        fun replaceOnce(source:String, old:String, replacement:String):String {
            require(source.indexOf(old)>=0 && source.indexOf(old)==source.lastIndexOf(old)) {
                "Cloud history UI anchor absent or ambiguous: " + old.take(75)
            }
            return source.replace(old,replacement)
        }
        val appPath = "com/ghostdeveloper/spdecode/SpDecodeApp.kt"
        val activityPath = "com/ghostdeveloper/spdecode/MainActivity.kt"
        var app = originalRoot.file("SpDecodeApp.kt").asFile.readText(Charsets.UTF_8)
        // C0 now already passes cloudFormats and cloudTextFormats to FormatsScreen.
        // The frozen source must not be patched a second time with the old
        // FormatsScreen() / fileFormats signatures. Keep only Cloud-only
        // notices, history actions and preview protections below.
        app = replaceOnce(app,
            "(formats + listOfNotNull(AndroidDecoderCatalog.detect(\"preview.solid\",formats)))",
            "(formats + if(BuildConfig.SPDECODE_CLOUD_ENABLED && cloudFormats.isNotEmpty())\n" +
            "            emptyList() else listOfNotNull(AndroidDecoderCatalog.detect(\"preview.solid\",formats)))")
        app = replaceOnce(app,
            "Text(stringResource(R.string.catalog_note), fontSize = 13.sp,",
            "Text(stringResource(if(BuildConfig.SPDECODE_CLOUD_ENABLED && cloudFormats.isNotEmpty())\n" +
            "            R.string.formats_remote_catalog_note else R.string.catalog_note), fontSize = 13.sp,")
        app = replaceOnce(app,
            "stringResource(\n                            if (extensions.all { it.isPending })",
            "stringResource(\n                            if(BuildConfig.SPDECODE_CLOUD_ENABLED && cloudFormats.isNotEmpty())\n" +
            "                                R.string.formats_cloud_ready_short\n" +
            "                            else if (extensions.all { it.isPending })")
        app = replaceOnce(app,
            "    onDeleteSelected:(Set<String>)->Unit,\n    onFavorite:",
            "    onDeleteSelected:(Set<String>)->Unit,\n    onExportHistory:(DecodeView)->Unit,\n    onFavorite:")
        app = replaceOnce(app,
            "    whatsNew:Boolean=false,",
            "    largeResultWarning:Boolean=false,\n    onDismissLargeResultWarning:()->Unit={},\n    whatsNew:Boolean=false,")
        app = replaceOnce(app,
            "1->HistoryScreen(session,onSelect,onDeleteSelected,onClear,onImportMultiple,onFavorite)",
            "1->HistoryScreen(session,onSelect,onDeleteSelected,onClear,onImportMultiple,onFavorite,onExportHistory)")
        app = replaceOnce(app,
            "Text(stringResource(R.string.decode_progress_title),",
            "Text(stringResource(if(BuildConfig.SPDECODE_CLOUD_ENABLED && progressStage==1) " +
                "R.string.cloud_decode_progress_title else R.string.decode_progress_title),")
        app = replaceOnce(app,
            "else->R.string.decode_progress_decoding",
            "else->if(BuildConfig.SPDECODE_CLOUD_ENABLED) " +
                "R.string.cloud_decode_progress_message else R.string.decode_progress_decoding")
        app = replaceOnce(app,
            "        if(pendingServerVpnCatalogVersion!=null && !busy && !whatsNew) {",
            "        if(BuildConfig.SPDECODE_CLOUD_ENABLED) com.ghostdeveloper.spdecode.cloud.NpvsRecipientPicker.Content()\n" +
                "        if(BuildConfig.SPDECODE_CLOUD_ENABLED) com.ghostdeveloper.spdecode.cloud.HttpCustomCloudPrompt.Content()\n" +
                "        if(pendingServerVpnCatalogVersion!=null && !busy && !whatsNew) {")
        app = replaceOnce(app,
            "        if(busy) Dialog(",
            "        if(busy && !com.ghostdeveloper.spdecode.cloud.NpvsRecipientPicker.isShowing && !com.ghostdeveloper.spdecode.cloud.HttpCustomCloudPrompt.isShowing) Dialog(")
        app = replaceOnce(app,
            "        if(error!=null && !busy) AlertDialog(",
            "        if(largeResultWarning && !busy) " +
                "com.ghostdeveloper.spdecode.cloud.CloudLargeResultNotice(onDismissLargeResultWarning)\n" +
                "        if(error!=null && !busy) AlertDialog(")
        app = replaceOnce(app,
            "    onFavorite: (String, Boolean) -> Unit,\n) {",
            "    onFavorite: (String, Boolean) -> Unit,\n" +
                "    onExportHistory: (DecodeView) -> Unit,\n) {")
        app = replaceOnce(app,
            """                            IconButton(onClick={
                                deletingAll=false;deletion=setOf(entry.id)
                            }) {
                                Icon(Icons.Outlined.DeleteOutline,
                                    stringResource(R.string.history_delete_one),tint=Secondary)
                            }""",
            """                            com.ghostdeveloper.spdecode.cloud.CloudHistoryEntryActions(
                                entry=entry,
                                onExport={onExportHistory(entry)},
                                onDelete={deletingAll=false;deletion=setOf(entry.id)},
                            )""")
        // C0 SpDecodeApp is immutable. Informational notices are injected
        // ONLY into the Cloud variant, along with matching MainActivity args.
        app = replaceOnce(app,
            "    onDismissError:()->Unit,",
            "    onDismissError:()->Unit,\n    noticeOnly:Boolean=false,".replace("\n","\n"))
        app = replaceOnce(app,
            "title={Text(stringResource(errorTitle))}",
            "title={Text(stringResource(if(noticeOnly) " +
                "R.string.cloud_failure_notice_title else errorTitle))}")

        app = replaceOnce(app,
            """            dismissButton={TextButton(onClick={
                if(canReportError)onReportError()
                else {
                    onDismissError()
                    onExternalLink("https://t.me/Gh0stDeveloper")
                }
            }) {
                Text(stringResource(if(canReportError)R.string.cloud_report_action
                    else R.string.decode_notice_contact),color=White)
            }},""",
            """            dismissButton={
                if(!noticeOnly) TextButton(onClick={
                    if(canReportError)onReportError()
                    else {
                        onDismissError()
                        onExternalLink("https://t.me/Gh0stDeveloper")
                    }
                }) {
                    Text(stringResource(if(canReportError)R.string.cloud_report_action
                        else R.string.decode_notice_contact),color=White)
                }
            },""")
        var activity = originalRoot.file("MainActivity.kt").asFile.readText(Charsets.UTF_8)
        // Global Cloud panel has two arguments, unlike the single-input legacy
        // panel in the main source set. Adapt only the generated Cloud Activity.
        // Never add an API endpoint, key or server policy to Kotlin.
        activity = replaceOnce(activity,
            """                onDecodeCloud={reference->decodeCloud("auto",reference)},""",
            """                onDecodeCloud={provider,reference->decodeCloud(provider,reference)},""")
        // Only the Cloud artifact uses the verified downloadable text inventory.
        // Preserve C0's legacy fallback without leaking it into Cloud builds.
        activity = replaceOnce(activity,
            """        val candidate=(if(BuildConfig.SPDECODE_CLOUD_ENABLED)
            CloudTextFormats.identify(userText,textRoutes) else null)
            ?:TextProtocolDecoder.identify(userText)""",
            """        val candidate=if(BuildConfig.SPDECODE_CLOUD_ENABLED)
            CloudTextFormats.identify(userText,textRoutes)
            else TextProtocolDecoder.identify(userText)""")
        activity = replaceOnce(activity,
            "                error=message,",
            "                error=message,\n                noticeOnly=messageIsCredentialNotice,")
        // Navigation already uses the in-memory catalog snapshot. Do not add
        // refresh hooks when generating Cloud UI sources.
        // Android 15/16: Cloud builds opt into edge-to-edge on older devices too.
        // The original C0 UI sources stay byte-for-byte unchanged.
        activity = replaceOnce(activity,
            "import androidx.activity.ComponentActivity",
            "import androidx.activity.ComponentActivity\n" +
                "import androidx.activity.SystemBarStyle\n" +
                "import androidx.activity.enableEdgeToEdge")
        activity = replaceOnce(activity,
            """        @Suppress("DEPRECATION")
        window.statusBarColor=android.graphics.Color.BLACK
        @Suppress("DEPRECATION")
        window.navigationBarColor=android.graphics.Color.BLACK
        window.decorView.systemUiVisibility=0""",
            """        // Edge-to-edge is explicit for API 24-34 and enforced for API 35+.
        // SpDecodeApp pads system bars/cutout only (no IME), so tabs stay fixed.
        enableEdgeToEdge(
            statusBarStyle=SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle=SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )""")
        activity = replaceOnce(activity,
            "    private var stagedExport:String?=null",
            "    private var stagedExport:String?=null\n" +
                "    private var showLargeResultWarning by mutableStateOf(false)")
        activity = replaceOnce(activity,
            "                onDeleteSelected={ids->deleteHistory(ids)},",
            """                onDeleteSelected={ids->deleteHistory(ids)},
                onExportHistory={entry->scope.launch {
                    try {
                        val opened=if(entry.metadataOnly)historyStore.open(entry.id) else entry
                        sessionVm.stagedResultExport=opened to ResultExport.JSON
                        val safe=opened.filename.substringBeforeLast('.')
                            .replace(Regex("[^A-Za-z0-9._-]"),"_").take(50).ifEmpty{"spdecode"}
                        jsonExporter.launch(safe+"-decoded.json")
                    }catch(error:CancellationException){throw error}
                     catch(_:Exception){toast(R.string.write_error)}
                }},
            """.trimEnd())
        activity = replaceOnce(activity,
            "                onDecodeServerCatalog={decodeNurServers()},",
            """                onDecodeServerCatalog={decodeNurServers()},
                largeResultWarning=showLargeResultWarning,
                onDismissLargeResultWarning={showLargeResultWarning=false},""")
        activity = replaceOnce(activity,
            "    private fun decodeText(userText:String,password:ByteArray?=null) {",
            """    // Catalog JSON uses the native indexed, scrollable result viewer.
    // Keep its full text visible on Home without a history-only notice.
    private fun presentDecodedRecord(entry:DecodeView, stored:Boolean):Boolean {
        val catalog=entry.extension=="nurservers" || entry.extension=="vpnservers"
        if(catalog) {
            showLargeResultWarning=false
            result=entry
            reveal=false
            return false
        }
        // Retain the existing unusually-large file/text safeguard.
        val large=BuildConfig.SPDECODE_CLOUD_ENABLED && stored &&
            entry.rawText.length>=250_000
        if(large) {
            result=null
            reveal=false
            showLargeResultWarning=true
        }else result=entry
        return large
    }

    private fun decodeText(userText:String,password:ByteArray?=null) {""")
        // Dedicated replacements preserve the original flows on all formats.
        fun updateResultBlock(start:String,end:String,entry:String,saved:String):Unit {
            val from=activity.indexOf(start)
            val to=activity.indexOf(end,from+start.length)
            require(from>=0 && to>from) {"Cloud activity decode section unavailable: "+start}
            var section=activity.substring(from,to)
            section=replaceOnce(section,"                result="+entry,
                "                val previewDeferred=presentDecodedRecord("+entry+","+saved+")")
            section=replaceOnce(section,"historyPreferences.setSelectedId("+entry+".id)",
                "historyPreferences.setSelectedId(if(previewDeferred) null else "+entry+".id)")
            section=replaceOnce(section,"                tab=0","                tab=if(previewDeferred)1 else 0")
            section=section.replace(
                "if(BuildConfig.SPDECODE_ADS_ENABLED)\n                    onlineAds?.onSavedResult(",
                "if(BuildConfig.SPDECODE_ADS_ENABLED && !previewDeferred)\n                    onlineAds?.onSavedResult(")
            activity=activity.substring(0,from)+section+activity.substring(to)
        }
        updateResultBlock("    private fun decodeText(userText:String,password:ByteArray?=null) {",
            "    private fun decodeCloud(provider:String,reference:String) {","record","stored")
        updateResultBlock("    private fun decodeCloud(provider:String,reference:String) {",
            "    private fun decodeNurServers() {","record","stored")
        updateResultBlock("    private fun decodeNurServers() {",
            "    private fun clearVisibleResult() {","record","saved")
        // Catalog JSON can be rendered with the native indexed viewer, while
        // maintaining the complete raw result for export.
        updateResultBlock("    private fun decodeServerVpnProvider(id:String) {",
            "    private fun importFiles(uris:List<Uri>,","record","saved")
        // Cloud MainActivity already classifies provider exceptions.
        // Batch files use the same safe preview rule for exceptionally large
        // outputs, but ordinary files retain their original navigation.
        val batchStart=activity.indexOf("    private fun importFiles(uris:List<Uri>,")
        require(batchStart>=0)
        val batchEnd=activity.indexOf("    private fun clearHistory()",batchStart)
        require(batchEnd>batchStart)
        var batch=activity.substring(batchStart,batchEnd)
        // Never display user payloads, full filenames, credentials or exceptions.
        // The base Activity already re-reads the verified local encrypted
        // formats before each import. Keep the Cloud-only opt-in refresh
        // behavior when a suffix is not recognized by that snapshot.
        batch=replaceOnce(batch,
            "                val verifiedImportFormats=if(BuildConfig.SPDECODE_CLOUD_ENABLED) {",
            """                var checkedUnknownSuffix=false
                var verifiedImportFormats=if(BuildConfig.SPDECODE_CLOUD_ENABLED) {""")
        batch=replaceOnce(batch,
            """                    val supported=ImportFormatRouter.detect(
                        routingName,BuildConfig.SPDECODE_CLOUD_ENABLED,
                        verifiedImportFormats
                    ) { AndroidDecoderCatalog.read(this@MainActivity) }
                        ?:throw DecodeFailure(R.string.unsupported)""",
            """                    var candidateFormat=ImportFormatRouter.detect(
                        routingName,BuildConfig.SPDECODE_CLOUD_ENABLED,
                        verifiedImportFormats
                    ) { AndroidDecoderCatalog.read(this@MainActivity) }
                    if(candidateFormat==null && BuildConfig.SPDECODE_CLOUD_ENABLED &&
                        !checkedUnknownSuffix && CloudCatalogUpdates.enabled(this@MainActivity)) {
                        checkedUnknownSuffix=true
                        try {
                            serverVpnApps=serverVpnCatalog.refreshIfDue(force=true)
                            verifiedImportFormats=serverVpnCatalog.cachedFormats()
                            fileFormats=verifiedImportFormats
                            candidateFormat=ImportFormatRouter.detect(
                                routingName,true,verifiedImportFormats
                            ) { AndroidDecoderCatalog.read(this@MainActivity) }
                        }catch(error:CancellationException){throw error}
                         catch(_:Exception){ /* Keep the last verified snapshot. */ }
                    }
                    val supported=candidateFormat?:throw DecodeFailure(R.string.unsupported)""")
        batch=replaceOnce(batch,
            "cloudClient.decodeFile(supported.suffix,input,password=secret,",
            """cloudClient.decodeFile(supported.suffix,input,password=secret,
                                    allowPasswordFromCatalog="password" in supported.credentialFields,""")
        batch=replaceOnce(batch,
            "cloudPassword?:hcPassword,hcHwid,",
            """cloudPassword?:hcPassword,hcHwid,
                                allowPasswordFromCatalog="password" in supported.credentialFields,""")
        batch=replaceOnce(batch,
            "CloudCredentialPolicy.fileNeedsPasswordDialog(supported.suffix) &&",
            """(CloudCredentialPolicy.fileNeedsPasswordDialog(supported.suffix) ||
                                (supported.suffix!="hc" &&
                                 "password" in supported.credentialFields)) &&""")
        batch=replaceOnce(batch,"                var failedProtectedHc=false",
            "                var failedProtectedHc=false\n" +
                "                val cloudFailureMessages=mutableListOf<String>()")
        // MainActivity already passes (uri,cause) to the import callback.
        require(batch.contains("                    onFailure={uri,cause->")) {
            "Cloud batch diagnostic callback missing"
        }
        batch=replaceOnce(batch,
            "                        if(ImportFilenameNormalizer.forDetection(prepared?.filename?:filename)\n                            .endsWith(\".npvs\",ignoreCase=true) &&",
            """                        // Unsupported formats are expected compatibility
                        // outcomes, not additional generic errors.
                        if(!(cause is DecodeFailure && cause.stringId==R.string.unsupported) &&
                            (cause as? CloudDecodeClient.Failure)?.code!="UNSUPPORTED_FORMAT") {
                            cloudFailureMessages.add(
                                com.ghostdeveloper.spdecode.cloud.CloudUserErrors.message(
                                    this@MainActivity,cause))
                        }
                        if(ImportFilenameNormalizer.forDetection(prepared?.filename?:filename)
                            .endsWith(".npvs",ignoreCase=true) &&""")
        batch=replaceOnce(batch,
            "                        else->summary\n                    }\n                    tab=0",
            """                        else->summary
                    }
                    if(!messageIsCredentialNotice && cloudFailureMessages.isNotEmpty()) {
                        message=message + "\\n\\n" +
                            cloudFailureMessages.distinct().take(3).joinToString("\\n")
                    }
                    tab=0""")
        batch=replaceOnce(batch,"                    result=processed",
            "                    val previewDeferred=presentDecodedRecord(processed,saved)")
        batch=replaceOnce(batch,"historyPreferences.setSelectedId(processed.id)",
            "historyPreferences.setSelectedId(if(previewDeferred) null else processed.id)")
        batch=replaceOnce(batch,
            "                    tab=0\n                    if(BuildConfig.SPDECODE_ADS_ENABLED)\n                        onlineAds?.onSavedResult(this@MainActivity,processed.id,saved,cloudClient.consumeAdsDirective())\n                        PlayRatingPrompt.onDecodeSuccess(this@MainActivity)\n                }\n                if(generation==importGeneration",
            "                    tab=if(previewDeferred)1 else 0\n                    if(BuildConfig.SPDECODE_ADS_ENABLED && !previewDeferred)\n                        onlineAds?.onSavedResult(this@MainActivity,processed.id,saved,cloudClient.consumeAdsDirective())\n                        PlayRatingPrompt.onDecodeSuccess(this@MainActivity)\n                }\n                if(generation==importGeneration")
        activity=activity.substring(0,batchStart)+batch+activity.substring(batchEnd)

        // Compatible export changes only the generated Cloud menu; C0 source
        // hashes and the clipboard's three existing options stay intact.
        app = replaceOnce(app,
            """                            Triple(ResultExport.ORIGINAL,R.string.original_option,Icons.Outlined.Code)
                        ).forEach""",
            """                        ).let { options ->
                            if(copy || current.compatibleExport==null)
                                options + Triple(ResultExport.ORIGINAL,R.string.original_option,Icons.Outlined.Code)
                            else options
                        }.forEach""")
        app = replaceOnce(app,
            """                        }
                    }
                },
                confirmButton={TextButton(onClick={dialog=null}){""",
            """                        }
                        if(!copy) com.ghostdeveloper.spdecode.cloud.CompatibleExportButton(current,onDone={dialog=null})
                    }
                },
                confirmButton={TextButton(onClick={dialog=null}){""")

        // The shared header now shows one refresh control without the Credits shortcut.
        // Cloud builds replace that control with the authenticated catalog component.
        app = replaceOnce(app,
            """            OutlinedButton(
                onClick=onRefreshServerVpn,enabled=enableServerVpnRefresh,
                modifier=Modifier.testTag("server_vpn_manual_refresh"),
                contentPadding=PaddingValues(horizontal=12.dp,vertical=7.dp),
            ) {
                if(refreshingServerVpn) CircularProgressIndicator(
                    modifier=Modifier.size(17.dp),strokeWidth=2.dp,color=White)
                else Icon(Icons.Outlined.Refresh,null,tint=White,
                    modifier=Modifier.size(17.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(if(refreshingServerVpn) R.string.catalog_checking
                    else R.string.catalog_check_action),fontSize=12.sp,color=White)
            }
""",
            """            com.ghostdeveloper.spdecode.cloud.CatalogRefreshControl(
                refreshingServerVpn,enableServerVpnRefresh,onRefreshServerVpn)
""")
        app = replaceOnce(app,
            "        if(catalogLoading) Row(verticalAlignment=Alignment.CenterVertically) {",
            """        if(BuildConfig.SPDECODE_CLOUD_ENABLED && cloudFormats.isEmpty() && catalogLoading) {
            com.ghostdeveloper.spdecode.cloud.CatalogEmptyLoading(catalogProgress,Modifier.weight(1f))
            return@Column
        }
        if(catalogLoading) Row(verticalAlignment=Alignment.CenterVertically) {""")
        app = replaceOnce(app,
            "            if(catalogLoading) {\n                Row(verticalAlignment=Alignment.CenterVertically) {",
            """            if(apps.isEmpty() && catalogLoading) {
                com.ghostdeveloper.spdecode.cloud.CatalogEmptyLoading(catalogProgress,Modifier.weight(1f))
                return@Column
            }
            if(catalogLoading) {
                Row(verticalAlignment=Alignment.CenterVertically) {""")
        activity = replaceOnce(activity,
            "        super.onResume()",
            """        super.onResume()
        com.ghostdeveloper.spdecode.cloud.CloudNotifications.ensureScheduled(this)
        com.ghostdeveloper.spdecode.cloud.CloudNotifications.enqueue(this)""")
        activity = replaceOnce(activity,
            "                            CloudLegalConsent.revoke(this@MainActivity)",
            """                            com.ghostdeveloper.spdecode.cloud.CloudNotifications.setEnabled(this@MainActivity,false)
                            CloudLegalConsent.revoke(this@MainActivity)""")


        // Cloud-only UI adaptation; the C0-locked original screens stay unchanged.
        app = replaceOnce(app,"onDecodeCloud:(String)->Unit={}",
            "onDecodeCloud:(String,String)->Unit={_,_->}")
        app = replaceOnce(app,
            "onDecodeCloud=onDecodeCloud,\n                        highlightGuide=",
            "onDecodeCloud=onDecodeCloud,cloudTextFormats=cloudTextFormats,\n                        highlightGuide=")
        app = replaceOnce(app,
            "    onDecodeCloud:(String)->Unit,\n    highlightGuide:Int?=null,",
            "    onDecodeCloud:(String,String)->Unit,\n    cloudTextFormats:List<CloudTextRoute>,\n    highlightGuide:Int?=null,")
        app = replaceOnce(app,
            "Text(stringResource(R.string.cloud_http_injector_open),",
            "Text(stringResource(R.string.cloud_global_title),")
        app = replaceOnce(app,
            """if(cloudExpanded) HttpInjectorCloudPanel(
            enabled=!busy,
            onDecode={input->
                awaitingCloudResult=true
                onDecodeCloud(input)
            },
        )""",
            """if(cloudExpanded) GlobalCloudImportPanel(
            enabled=!busy,
            onDecode={input->
                awaitingCloudResult=true
                onDecodeCloud("auto",input)
            },
        )""")
        app = replaceOnce(app,
            "supportedFormats=cloudFormats,supportedTextFormats=cloudTextFormats,",
            "supportedFormats=cloudFormats,supportedTextFormats=cloudTextFormats.filterNot{it.kind==\"cloud\"&&it.suffix==\"hc\"},")

        // C0 remains immutable. Only the Play AAB receives the official
        // updater host and the suppression of Telegram's external APK prompt.
        if (enablePlayUpdates) {
            app=replaceOnce(app,
                "    onUsageAnalytics:(Boolean)->Unit={},",
                "    onUsageAnalytics:(Boolean)->Unit={},\n" +
                    "    onModalVisible:(Boolean)->Unit={},")
            app=replaceOnce(app,
                "    var dialog by remember{mutableStateOf<String?>(null)}",
                "    var dialog by remember{mutableStateOf<String?>(null)}\n" +
                    "    LaunchedEffect(dialog) { onModalVisible(dialog != null) }")
            activity=replaceOnce(activity,
                "    private var showLargeResultWarning by mutableStateOf(false)",
                "    private var showLargeResultWarning by mutableStateOf(false)\n" +
                    "    private var playUpdateVisible by mutableStateOf(false)\n" +
                    "    private var internalDialogVisible by mutableStateOf(false)")
            activity=replaceOnce(activity,
                "                cloudWhatsNew=cloudWhatsNew,",
                "                cloudWhatsNew=cloudWhatsNew,\n" +
                    "                onModalVisible={internalDialogVisible=it},")
            activity=replaceOnce(activity,
                "                availableAppUpdate=availableAppUpdate,",
                "                availableAppUpdate=null,")
            activity=replaceOnce(activity,
                "                whatsNew=showWhatsNew,",
                "                whatsNew=showWhatsNew && !playUpdateVisible,")
            activity=replaceOnce(activity,
                "                pendingServerVpnCatalogVersion=pendingServerVpnCatalogVersion,",
                "                pendingServerVpnCatalogVersion=if(playUpdateVisible) null else pendingServerVpnCatalogVersion,")
            activity=replaceOnce(activity,
                "            if(!busy) pendingCloudPasswordFile?.let { candidate ->",
                """            // The Play host does not exist in the Telegram APK.
            if (!showBrandedSplash) com.ghostdeveloper.spdecode.cloud.PlayInAppUpdateHost(
                allowPresentation=!busy && !showCloudLegal &&
                    (!showWhatsNew || playUpdateVisible) && message==null &&
                    (pendingServerVpnCatalogVersion==null || playUpdateVisible) &&
                    pendingCloudPasswordFile==null && pendingCloudPasswordText==null &&
                    pendingCredentialImport==null && guideStep==null &&
                    !internalDialogVisible &&
                    !com.ghostdeveloper.spdecode.cloud.NpvsRecipientPicker.isShowing &&
                    !com.ghostdeveloper.spdecode.cloud.HttpCustomCloudPrompt.isShowing,
                language=selectedLanguage,
                onExclusive={ active ->
                    playUpdateVisible=active
                    if(active) availableAppUpdate=null
                },
            )
            if(!busy) pendingCloudPasswordFile?.let { candidate ->""")
        }
        listOf(appPath to app, activityPath to activity).forEach { (name,content)->
            val output=cloudHistoryUiRoot.get().file(name).asFile
            output.parentFile.mkdirs()
            output.writeText(content,Charsets.UTF_8)
        }
    }
}

val prepareCloudOnlySources = tasks.register<Sync>("prepareCloudOnlySources") {
    from("src/main/java") {
        exclude("com/ghostdeveloper/spdecode/parity/**")
        exclude("com/ghostdeveloper/spdecode/TextProtocolDecoder.kt")
        exclude("com/ghostdeveloper/spdecode/TextPhaseGPort.kt")
        exclude("com/ghostdeveloper/spdecode/HttpInjectorCloudPort.kt")
        exclude("com/ghostdeveloper/spdecode/NurTunnelServerCatalog.kt")
        exclude("com/ghostdeveloper/spdecode/SpDecodeApp.kt")
        exclude("com/ghostdeveloper/spdecode/MainActivity.kt")
        exclude("com/ghostdeveloper/spdecode/FunctionalSettingsPanel.kt")
    }
    // This catalog is public display metadata, not a decryption engine.
    from("src/main/java/com/ghostdeveloper/spdecode/parity/AndroidDecoderCatalog.kt") {
        into("com/ghostdeveloper/spdecode/parity")
    }
    // Encrypted-catalog reader only; no other parity/decoder code in Cloud.
    from("src/main/java/com/ghostdeveloper/spdecode/parity/Q7.kt") {
        into("com/ghostdeveloper/spdecode/parity")
    }
    from("src/cloud/java")
    if(enableAdMobAds) from("src/ads/java")
    if (enablePlayUpdates) from("src/playUpdate/java")
    dependsOn(prepareCloudHistoryUiSource)
    from(cloudHistoryUiRoot)
    dependsOn(prepareSettingsSource)
    from(settingsRoot)
    into(cloudSourceRoot)
}
val prepareCloudAssets = tasks.register<Sync>("prepareCloudAssets") {
    // No encrypted vault files, generated runtime vault key, network provider
    // endpoints, profile tables or other original decoder source materials.
    // The decoder catalog arrives only encrypted via prepareCatalogVault.
    from("src/main/assets") {
        include("racha-fuego-naranja.gif", "racha-fuego-violeta.gif", "cofre_cerrado.gif", "cofre_abierto.gif")
    }
    if (enablePlayUpdates) from("src/playUpdate/assets/spdecode-play-updates-enabled.marker")
    // Google package-name ownership proof is a temporary CI-only APK. It is
    // NEVER included in ordinary Play AABs, external beta APKs or debug APKs.
    if (providers.environmentVariable("SPDECODE_ADI_VERIFICATION_BUILD").orNull == "true") {
        require(enableCloud) { "Package ownership proof requires a Cloud build" }
        val proof=file("src/main/assets/adi-registration.properties")
        require(proof.isFile && proof.length() in 16L..128L) {
            "Missing ephemeral Play Console package-ownership identifier"
        }
        from(proof)
    }
    into(cloudAssetRoot)
}

android {
    namespace = "com.ghostdeveloper.spdecode"
    // The app offers an independent in-app language picker. Google Play must
    // install every packaged locale from the AAB (including offline switches),
    // not deliver language configuration splits based on the device language.
    bundle {
        language {
            enableSplit = false
        }
    }
    if (nativeOffline) {
        // Standalone offline application: only its own UI, resources and JNI engine.
        sourceSets.getByName("main").manifest.srcFile("src/offlineNative/AndroidManifest.xml")
        sourceSets.getByName("main").java.setSrcDirs(listOf(file("src/offlineNative/java")))
        sourceSets.getByName("main").res.setSrcDirs(listOf(file("src/offlineNative/res")))
        sourceSets.getByName("main").assets.setSrcDirs(emptyList<File>())
        sourceSets.getByName("androidTest").java.setSrcDirs(listOf(file("src/offlineNative/androidTest")))
    } else if (enableCloud) {
        // Cloud source inputs are isolated from all 107 local engine classes.
        sourceSets.getByName("main").manifest.srcFile("src/cloud/AndroidManifest.xml")
        sourceSets.getByName("main").java.setSrcDirs(listOf(cloudSourceRoot))
        sourceSets.getByName("main").java.srcDir(catalogVaultKotlin)
        sourceSets.getByName("main").assets.setSrcDirs(listOf(cloudAssetRoot, catalogVaultAssets))
        // The Cloud binary deliberately excludes local decoder implementations.
        // Compile only Cloud instrumentation; historical offline suites use the
        // legacy test source set and would reference absent local engines.
        sourceSets.getByName("androidTest").java.setSrcDirs(
            listOf(file("src/cloudAndroidTest/java")))
    } else {
        // Non-distributed legacy baseline only, to protect historical CI.
        sourceSets.getByName("main").assets.setSrcDirs(listOf(vaultPackagedAssets, catalogVaultAssets))
        sourceSets.getByName("main").java.srcDir(vaultGeneratedKotlin)
        sourceSets.getByName("main").java.srcDir(catalogVaultKotlin)
    }
    // Viewer and native result tests exercise the same production classes in both builds.
    if (!nativeOffline) sourceSets.getByName("androidTest").java.srcDir("src/sharedAndroidTest/java")
    compileSdk = 36
    ndkVersion = "27.2.12479018"
    defaultConfig {
        applicationId = "com.ghostdeveloper.spdecode"
        if(nativeOffline) applicationId = "com.ghostdeveloper.spdecode" + ".offline"
        if(debugSuffixBuild) applicationId = "com.ghostdeveloper.spdecode" + ".debug"
        minSdk = 24
        targetSdk = 36
        versionCode = 70
        versionName = "1.1.55"
        if(nativeOffline) versionName = listOf("1.1.27", "offline.alpha1").joinToString("-")
        if(debugSuffixBuild) versionName = listOf("1.1.55", "debug").joinToString("-")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // A public API origin is not a secret; all server secrets stay in the VPS.
        buildConfigField("boolean", "SPDECODE_CLOUD_ENABLED", enableCloud.toString())
        // Canonical cloud protocol version. The .debug verification build keeps
        // a -debug versionName for display, but native proof signing and the
        // server contract require strict x.y.z; production value is identical
        // to versionName, so Play behavior does not change.
        buildConfigField("String", "SPDECODE_PROTOCOL_VERSION", "\"1.1.52\"")
        buildConfigField("boolean", "SPDECODE_PLAY_UPDATES", enablePlayUpdates.toString())
        buildConfigField("boolean", "SPDECODE_ADS_ENABLED", enableAdMobAds.toString())
        buildConfigField("String", "SPDECODE_ADMOB_BANNER_ID", "\""+(if(enableAdMobAds)admobBannerId else "")+"\"")
        buildConfigField("String", "SPDECODE_ADMOB_INTERSTITIAL_ID", "\""+(if(enableAdMobAds)admobInterstitialId else "")+"\"")
        // Public trust anchors; never package any recipient private key.
        // Public HPKE pin lives as masked bytes in native C++, not in BuildConfig.

        // Public Firebase application identifiers. Service-account keys stay exclusively on the VPS.
        mapOf("APP_ID" to "1:[0-9]+:android:[a-f0-9]+", "API_KEY" to "[A-Za-z0-9_-]{30,80}",
            "PROJECT_ID" to "[a-z][a-z0-9-]{4,60}", "SENDER_ID" to "[0-9]{5,30}").forEach { (key,pattern)->
            val value=providers.gradleProperty("noticeFirebase$key").orNull.orEmpty()
            require(value.isEmpty() || value.matches(Regex(pattern))) { "Invalid Firebase public identifier" }
            buildConfigField("String","NOTICE_FIREBASE_$key", "\"$value\"")
        }
        val noticeKeys=listOf("APP_ID","API_KEY","PROJECT_ID","SENDER_ID").map {
            providers.gradleProperty("noticeFirebase$it").orNull.orEmpty().isNotEmpty() }
        require(noticeKeys.all {it} || noticeKeys.none {it}) { "Firebase notice config must be complete" }
        manifestPlaceholders["spdecodeAdMobAppId"] = if(enableAdMobAds) admobAppId else ""
        externalNativeBuild {
            cmake {
                arguments += "-DSPDECODE_CLOUD_ORIGIN=$cloudOrigin"
                arguments += "-DSPDECODE_OFFLINE_NATIVE=" + (if(nativeOffline) "ON" else "OFF")
            }
        }
        resourceConfigurations += listOf("en", "es", "pt-rBR", "ar", "fa", "fr", "in", "ru", "de", "tr", "vi", "hi", "ja", "it",
            "tl", "ur", "bn", "th", "am", "uk", "ko", "zh-rCN", "ms", "pl", "ro",
            "sw", "ha", "ta", "my", "km", "ne", "uz", "sr", "el", "cs", "hu")
    }
    buildFeatures { compose = true; buildConfig = true }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    packaging {
        resources {
            // Bouncy Castle and jspecify both ship JVM 9 multi-release metadata;
            // Android does not execute those JVM-specific OSGi descriptors.
            excludes += "META-INF/versions/**"
        }
    }
    // Production keystore passwords are injected only at build time by CI.
    // Never commit keystores, signing secrets or their obfuscated equivalents.
    signingConfigs {
        val path=providers.environmentVariable("SPDECODE_RELEASE_STORE_FILE").orNull
        val storePass=providers.environmentVariable("SPDECODE_RELEASE_STORE_PASSWORD").orNull
        val alias=providers.environmentVariable("SPDECODE_RELEASE_KEY_ALIAS").orNull
        val keyPass=providers.environmentVariable("SPDECODE_RELEASE_KEY_PASSWORD").orNull
        if(!path.isNullOrBlank() && !storePass.isNullOrBlank() &&
            !alias.isNullOrBlank() && !keyPass.isNullOrBlank()) {
            create("production") {
                storeFile=file(path)
                storePassword=storePass
                keyAlias=alias
                keyPassword=keyPass
                enableV1Signing=true
                enableV2Signing=true
                enableV3Signing=true
            }
        }
    }
    buildTypes {
        debug {
            buildConfigField("String", "TRUSTED_SIGNER_SHA256", "\"\"")
            buildConfigField("String", "PLAY_APP_SIGNER_SHA256", "\"\"")
        }
        release {
            // R8 shrinks/obfuscates release code only; debug retains readable
            // symbols for instrumentation and diagnostics.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro")
            if(enableAdMobAds)proguardFiles("proguard-ads.pro")
            // Fingerprint of the permanent certificate, injected by release CI.
            val trustedSha = providers.environmentVariable("SPDECODE_TRUSTED_SIGNER_SHA256").orNull
                .orEmpty().lowercase()
            require(trustedSha.isEmpty() || trustedSha.matches(Regex("[0-9a-f]{64}"))) {
                "Invalid trusted release signer fingerprint"
            }
            buildConfigField("String", "TRUSTED_SIGNER_SHA256", "\"$trustedSha\"")
            // Google Play may sign installs with a distinct app-signing certificate.
            val playSigner=providers.environmentVariable("SPDECODE_PLAY_APP_SIGNER_SHA256").orNull
                .orEmpty().lowercase()
            require(playSigner.isEmpty() || playSigner.matches(Regex("[0-9a-f]{64}"))) {
                "Invalid Play App Signing certificate SHA-256"
            }
            buildConfigField("String", "PLAY_APP_SIGNER_SHA256", "\"$playSigner\"")
            signingConfig=signingConfigs.findByName("production")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    testOptions { animationsDisabled = true }
}

dependencies {
    // Ads SDK brings the empty listenablefuture variant; guava (already
    // on the classpath) provides ListenableFuture for WorkManager.
    configurations.configureEach {
        resolutionStrategy.dependencySubstitution {
            substitute(module("com.google.guava:listenablefuture"))
                .using(module("com.google.guava:guava:31.1-android"))
        }
    }
    testImplementation("junit:junit:4.13.2")
    if(enableAdMobAds) {
        // AdMob direct only: no mediation SDK (removed after the Play
        // Data safety rejection for undeclared Apps On Device data).
        implementation("com.google.android.ump:user-messaging-platform:3.2.0")
        implementation("com.google.android.gms:play-services-ads:23.6.0")
    }
    if(nativeOffline) {
        // Standalone APK: no Firebase, Play update, Room, WorkManager or Cloud SDK.
        val offlineBom = platform("androidx.compose:compose-bom:2025.04.01")
        implementation(offlineBom)
        implementation("androidx.activity:activity-compose:1.10.1")
        implementation("androidx.activity:activity-ktx:1.10.1")
        implementation("androidx.compose.runtime:runtime")
        implementation("androidx.compose.ui:ui")
        implementation("androidx.compose.foundation:foundation")
        implementation("androidx.compose.material3:material3")
        implementation("androidx.compose.material:material-icons-extended")
        implementation("androidx.compose.ui:ui-tooling-preview")
        debugImplementation("androidx.compose.ui:ui-tooling")
    } else {
        val composeBom = platform("androidx.compose:compose-bom:2025.04.01")
        implementation(composeBom)
        implementation("androidx.activity:activity-compose:1.10.1")
        // Release lint: ActivityResultContracts requires Fragment >=1.3.0.
        implementation("androidx.fragment:fragment:1.8.9")
        implementation("com.google.code.gson:gson:2.13.1")
        if(enableCloud){
            implementation("androidx.credentials:credentials:1.6.0")
            implementation("androidx.credentials:credentials-play-services-auth:1.6.0")
            implementation("com.google.android.libraries.identity.googleid:googleid:1.1.1")
        }
        if (enableCloud) implementation("com.google.firebase:firebase-messaging:25.0.0")
        if (enablePlayUpdates) {
            implementation("com.google.android.play:app-update:2.1.0")
            implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.0")
        }
        // Classic Play Integrity nonce flow; the verdict is verified in C3 server-side.
        implementation("com.google.android.play:integrity:1.6.0")
        // Official Google Play In-App Review window for the rating prompt.
        implementation("com.google.android.play:review:2.0.2")
        implementation("androidx.work:work-runtime-ktx:2.10.4")
        // Legacy decoders require BC; Cloud HPKE uses pinned native Mbed TLS.
        if (!enableCloud) implementation("org.bouncycastle:bcprov-jdk18on:1.86")
        implementation("androidx.activity:activity-ktx:1.10.1")
        implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.9.0")
        implementation("androidx.datastore:datastore-preferences:1.1.7")
        implementation("androidx.core:core-splashscreen:1.0.1")
        implementation("androidx.room:room-runtime:2.7.2")
        implementation("androidx.room:room-ktx:2.7.2")
        kapt("androidx.room:room-compiler:2.7.2")
        implementation("androidx.compose.ui:ui")
        implementation("androidx.compose.foundation:foundation")
        implementation("androidx.compose.material3:material3")
        implementation("androidx.compose.material:material-icons-extended")
        implementation("androidx.compose.ui:ui-tooling-preview")
        debugImplementation("androidx.compose.ui:ui-tooling")
    
        androidTestImplementation(composeBom)
        androidTestImplementation("androidx.compose.ui:ui-test-junit4")
        debugImplementation("androidx.compose.ui:ui-test-manifest")
        androidTestImplementation("androidx.test.ext:junit:1.2.1")
        androidTestImplementation("androidx.test:runner:1.6.2")
    }
}

// The generated Kotlin key and transformed assets must exist before each
// asset merge and Kotlin compilation, including unsigned CI and signed builds.
tasks.configureEach {
    if (name == "preBuild" ||
        (name.startsWith("merge") && name.endsWith("Assets")) ||
        (name.startsWith("compile") && name.endsWith("Kotlin")) ||
        name.startsWith("kaptGenerateStubs")) {
        if (nativeOffline) {
            // No generated legacy vault or Cloud source inputs in Offline.
        } else if (enableCloud) {
            dependsOn(prepareCloudOnlySources)
            dependsOn(prepareCloudAssets)
            dependsOn(prepareCatalogVault)
        } else {
            dependsOn(prepareSecureAssetVault)
            dependsOn(prepareCatalogVault)
        }
    }
}


