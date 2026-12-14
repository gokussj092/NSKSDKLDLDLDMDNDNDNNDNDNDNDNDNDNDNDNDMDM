package com.ghostdeveloper.spdecode.cloud

import android.app.Activity
import android.content.Context
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.android.play.core.appupdate.AppUpdateInfo
import com.google.android.play.core.appupdate.AppUpdateManagerFactory
import com.google.android.play.core.appupdate.AppUpdateOptions
import com.google.android.play.core.install.InstallStateUpdatedListener
import com.google.android.play.core.install.model.AppUpdateType
import com.google.android.play.core.install.model.InstallStatus
import com.google.android.play.core.install.model.UpdateAvailability

/**
 * Compiled ONLY into the Play AAB by -PspdecodePlayAab=true
 * -PspdecodePlayUpdates=true.
 *
 * Native Play window only (Pedro 2026-12-13): IMMEDIATE and FLEXIBLE both
 * launch Google Play's own update flow directly, and a downloaded flexible
 * update completes directly. There is no custom dialog or update UI in
 * this host. Play determines real eligibility, owns the UI and installs
 * updates. Cancellation and Play errors are nonfatal and never break
 * startup. No Android Publisher credentials, API endpoints, or private
 * server data here.
 */
@Composable
internal fun PlayInAppUpdateHost(
    allowPresentation: Boolean,
    // Kept for call-site compatibility; Play localizes its native window.
    @Suppress("UNUSED_PARAMETER") language: String,
    onExclusive: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val manager = remember(context) { AppUpdateManagerFactory.create(context) }
    val preferences = remember(context) {
        context.getSharedPreferences("spdecode-play-update-notices", Context.MODE_PRIVATE)
    }
    var downloaded by remember { mutableStateOf(false) }
    var completing by remember { mutableStateOf(false) }
    var flowRunning by remember { mutableStateOf(false) }
    var requesting by remember { mutableStateOf(false) }
    var lastCheck by remember { mutableLongStateOf(0L) }
    var lastFlowStarted by remember { mutableLongStateOf(0L) }
    var activeVersion by remember { mutableIntStateOf(0) }
    val allowedNow by rememberUpdatedState(allowPresentation)
    val exclusiveCallback by rememberUpdatedState(onExclusive)

    val launcher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult()
    ) { result ->
        flowRunning = false
        exclusiveCallback(false)
        if (result.resultCode != Activity.RESULT_OK && activeVersion > 0) {
            // Cancelled native Immediate/Flexible flow: don't prompt again
            // in a loop. A fresh AppUpdateInfo is fetched next time.
            preferences.edit().putLong(
                "cancel_${activeVersion}", System.currentTimeMillis()
            ).apply()
        }
    }

    fun start(info: AppUpdateInfo, kind: Int) {
        // AppUpdateInfo is single-use; after cancellation fetch a fresh one.
        activeVersion = info.availableVersionCode()
        flowRunning = true
        lastFlowStarted = SystemClock.elapsedRealtime()
        exclusiveCallback(true)
        try {
            val started = manager.startUpdateFlowForResult(
                info, launcher, AppUpdateOptions.newBuilder(kind).build()
            )
            if (!started) {
                flowRunning = false
                exclusiveCallback(false)
            }
        } catch (_: Exception) {
            flowRunning = false
            exclusiveCallback(false)
        }
    }

    fun refresh(force: Boolean = false) {
        if (!allowedNow || requesting || flowRunning || downloaded) return
        val now = SystemClock.elapsedRealtime()
        if (!force && lastCheck != 0L && now - lastCheck < 60_000L) return
        lastCheck = now
        requesting = true
        try {
            manager.appUpdateInfo.addOnSuccessListener { info ->
                requesting = false
                if (!allowedNow) return@addOnSuccessListener
                if (info.installStatus() == InstallStatus.DOWNLOADED) {
                    downloaded = true
                    exclusiveCallback(true)
                    return@addOnSuccessListener
                }
                if (info.installStatus() == InstallStatus.PENDING ||
                    info.installStatus() == InstallStatus.DOWNLOADING ||
                    info.installStatus() == InstallStatus.INSTALLING) {
                    // Flexible download is already managed by Google Play.
                    return@addOnSuccessListener
                }
                if (info.updateAvailability() ==
                    UpdateAvailability.DEVELOPER_TRIGGERED_UPDATE_IN_PROGRESS) {
                    if (info.isUpdateTypeAllowed(AppUpdateType.IMMEDIATE) &&
                        SystemClock.elapsedRealtime() - lastFlowStarted > 5_000L) {
                        start(info, AppUpdateType.IMMEDIATE)
                    }
                    return@addOnSuccessListener
                }
                if (info.updateAvailability() !=
                    UpdateAvailability.UPDATE_AVAILABLE) return@addOnSuccessListener
                val code = info.availableVersionCode()
                val nowMillis = System.currentTimeMillis()
                if (nowMillis - preferences.getLong("cancel_$code", 0L) <
                    60L * 60 * 1000) {
                    return@addOnSuccessListener
                }
                if (info.updatePriority() >= 4 &&
                    info.isUpdateTypeAllowed(AppUpdateType.IMMEDIATE)) {
                    start(info, AppUpdateType.IMMEDIATE)
                } else if (info.isUpdateTypeAllowed(AppUpdateType.FLEXIBLE) &&
                    nowMillis - preferences.getLong("prompt_$code", 0L) >=
                    24L * 60 * 60 * 1000) {
                    // Native flexible window directly, at most once a day
                    // per version so resumes never nag.
                    preferences.edit().putLong("prompt_$code", nowMillis).apply()
                    start(info, AppUpdateType.FLEXIBLE)
                }
            }.addOnFailureListener {
                requesting = false
                // Play may be unavailable (side-loaded, offline, or
                // ineligible). Do not emulate its availability using
                // Cloud version numbers; startup continues normally.
            }
        } catch (_: Exception) {
            requesting = false
        }
    }

    DisposableEffect(manager) {
        val listener = InstallStateUpdatedListener { state ->
            if (state.installStatus() == InstallStatus.DOWNLOADED) {
                downloaded = true
                flowRunning = false
                exclusiveCallback(true)
            }
        }
        // On a side-loaded AAB or a device without working Play services,
        // failure to register is nonfatal; availability remains Play-owned.
        val registered = runCatching { manager.registerListener(listener) }.isSuccess
        onDispose {
            if (registered) runCatching { manager.unregisterListener(listener) }
            exclusiveCallback(false)
        }
    }
    DisposableEffect(lifecycleOwner, allowPresentation) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && allowPresentation) {
                refresh(force = true)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    LaunchedEffect(allowPresentation) {
        if (allowPresentation) refresh()
    }
    // Downloaded flexible update: complete directly through Play, no
    // custom restart dialog. Failure keeps Play's DOWNLOADED state for a
    // retry on the next foreground entry and never blocks the app.
    LaunchedEffect(allowPresentation, downloaded) {
        if (allowPresentation && downloaded && !completing) {
            completing = true
            try {
                manager.completeUpdate()
                    .addOnFailureListener {
                        completing = false
                        downloaded = false
                        exclusiveCallback(false)
                    }
            } catch (_: Exception) {
                completing = false
                downloaded = false
                exclusiveCallback(false)
            }
        }
    }
}
