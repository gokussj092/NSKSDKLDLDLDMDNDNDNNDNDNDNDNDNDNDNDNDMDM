package com.ghostdeveloper.spdecode

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import com.google.android.play.core.review.ReviewManagerFactory
import kotlinx.coroutines.delay

/**
 * Rating prompt approved by Pedro (2026-12-14): shown only after successful
 * decodes, never on launch or after an error. "Rate now" launches the
 * official Google Play In-App Review window; if that request fails (for
 * example the app was not installed from Play), it falls back to opening
 * the Play Store listing. "Not now" reschedules the prompt for days later
 * and after more successful decodes; there is no permanent "No thanks".
 */
object PlayRatingPrompt {
    private val PREFS get() = Q3.d(41,9,252,210,181,154,112,86,127,4,249,130,190,159,105,77,47,27,237,201,165,128,119)
    private const val KEY_SUCCESSES = "rating_prompt_successes"
    private const val KEY_SUCCESSES_AT_PROMPT = "rating_prompt_successes_at_prompt"
    private const val KEY_LAST_PROMPT_AT = "rating_prompt_last_prompt_at"
    private const val KEY_DONE = "rating_prompt_done"

    internal const val SUCCESSES_BEFORE_PROMPT = 3
    internal const val SUCCESSES_BETWEEN_PROMPTS = 3
    internal const val COOLDOWN_MILLIS = 7L * 24 * 60 * 60 * 1000

    /** Pure eligibility rule, unit-tested in PlayRatingPromptTest. */
    internal fun isEligible(
        successes: Int,
        successesAtLastPrompt: Int,
        lastPromptAtMillis: Long,
        done: Boolean,
        nowMillis: Long,
    ): Boolean {
        if (done) return false
        if (successes < SUCCESSES_BEFORE_PROMPT) return false
        if (lastPromptAtMillis <= 0L) return true
        if (nowMillis - lastPromptAtMillis < COOLDOWN_MILLIS) return false
        return successes - successesAtLastPrompt >= SUCCESSES_BETWEEN_PROMPTS
    }

    private var pending by mutableStateOf(false)

    /** Call after every successful decode that produced a result. */
    fun onDecodeSuccess(context: Context) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val successes = prefs.getInt(KEY_SUCCESSES, 0) + 1
        prefs.edit().putInt(KEY_SUCCESSES, successes).apply()
        if (isEligible(
                successes = successes,
                successesAtLastPrompt = prefs.getInt(KEY_SUCCESSES_AT_PROMPT, 0),
                lastPromptAtMillis = prefs.getLong(KEY_LAST_PROMPT_AT, 0L),
                done = prefs.getBoolean(KEY_DONE, false),
                nowMillis = System.currentTimeMillis(),
            )
        ) {
            pending = true
        }
    }

    private fun markPrompted(context: Context) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.edit()
            .putInt(KEY_SUCCESSES_AT_PROMPT, prefs.getInt(KEY_SUCCESSES, 0))
            .putLong(KEY_LAST_PROMPT_AT, System.currentTimeMillis())
            .apply()
    }

    private fun markDone(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_DONE, true).apply()
    }

    private fun openPlayListing(activity: Activity) {
        val market = Intent(
            Intent.ACTION_VIEW,
            Uri.parse("market://details?id=" + activity.packageName),
        )
        try {
            activity.startActivity(market)
        } catch (_: ActivityNotFoundException) {
            runCatching {
                activity.startActivity(
                    Intent(
                        Intent.ACTION_VIEW,
                        Uri.parse(
                            "https://play.google.com/store/apps/details?id=" +
                                activity.packageName
                        ),
                    )
                )
            }
        }
    }

    private fun launchOfficialReview(activity: Activity) {
        // The user chose to rate: never ask again, whatever Play decides.
        markDone(activity)
        val manager = ReviewManagerFactory.create(activity)
        manager.requestReviewFlow().addOnCompleteListener { request ->
            if (request.isSuccessful) {
                // Google decides whether the window actually appears
                // (quota); completion does not reveal if the user rated.
                manager.launchReviewFlow(activity, request.result)
            } else {
                openPlayListing(activity)
            }
        }
    }

    /**
     * Host placed in MainActivity. [enabled] must be false while another
     * modal, the splash or a busy decode is on screen. A short delay lets
     * the result (and any interstitial) settle before asking.
     */
    @Composable
    fun Host(enabled: Boolean) {
        val context = LocalContext.current
        var visible by mutableStateOf(false)
        LaunchedEffect(pending, enabled) {
            if (pending && enabled) {
                delay(2_500)
                if (pending && enabled) visible = true
            }
        }
        if (!visible) return
        AlertDialog(
            onDismissRequest = {
                // Dismissing counts as "Not now": reschedule, do not nag.
                visible = false
                pending = false
                markPrompted(context)
            },
            title = {
                Text(
                    stringResource(R.string.rating_prompt_title),
                    fontWeight = FontWeight.Bold,
                )
            },
            text = { Text(stringResource(R.string.rating_prompt_body)) },
            confirmButton = {
                TextButton(onClick = {
                    visible = false
                    pending = false
                    (context as? Activity)?.let { launchOfficialReview(it) }
                }) {
                    Text(stringResource(R.string.rating_prompt_rate_now))
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    visible = false
                    pending = false
                    markPrompted(context)
                }) {
                    Text(stringResource(R.string.rating_prompt_not_now))
                }
            },
        )
    }
}
