package com.ghostdeveloper.spdecode

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager

/**
 * App launcher icon variants (SD monogram). Switching is done with the
 * activity-alias entries declared in AndroidManifest.xml: only one alias
 * is enabled at a time, and the enabled one defines the launcher icon.
 * The default (fresh install) is the gray icon.
 */
object AppIconManager {
    data class Variant(
        val id: String,
        val aliasSuffix: String,
        val labelRes: Int,
        val thumbnailRes: Int,
    )

    val variants = listOf(
        Variant("gray", ".LauncherIconGray", R.string.app_icon_gray, R.drawable.ic_launcher_foreground),
        Variant("green", ".LauncherIconGreen", R.string.app_icon_green, R.drawable.ic_launcher_foreground_green),
        Variant("violet", ".LauncherIconViolet", R.string.app_icon_violet, R.drawable.ic_launcher_foreground_violet),
        Variant("cyan", ".LauncherIconCyan", R.string.app_icon_cyan, R.drawable.ic_launcher_foreground_cyan),
        Variant("amber", ".LauncherIconAmber", R.string.app_icon_amber, R.drawable.ic_launcher_foreground_amber),
        Variant("white", ".LauncherIconWhite", R.string.app_icon_white, R.drawable.ic_launcher_foreground_white),
    )

    val defaultVariant: Variant get() = variants[0]

    fun currentVariant(context: Context): Variant {
        val pm = context.packageManager
        for (variant in variants) {
            val component = ComponentName(context, context.packageName + variant.aliasSuffix)
            if (pm.getComponentEnabledSetting(component) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
                return variant
            }
        }
        // Nothing set explicitly: the manifest default (gray) is active.
        return defaultVariant
    }

    fun setVariant(context: Context, variant: Variant) {
        val pm = context.packageManager
        for (candidate in variants) {
            val component = ComponentName(context, context.packageName + candidate.aliasSuffix)
            val state = if (candidate == variant) PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                else PackageManager.COMPONENT_ENABLED_STATE_DISABLED
            pm.setComponentEnabledSetting(component, state, PackageManager.DONT_KILL_APP)
        }
    }
}
