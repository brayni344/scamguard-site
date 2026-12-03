package com.scamguard.mobile

import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo

data class OverlayApp(val packageName: String, val label: String)

/** Lists launchable non-system apps whose overlay permission is currently allowed. This is only a lead, not proof of adware. */
object OverlayAppScanner {
    @Suppress("DEPRECATION")
    fun findAllowedOverlayApps(context: Context): List<OverlayApp> {
        val pm = context.packageManager
        val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val ops = context.getSystemService(AppOpsManager::class.java)
        return pm.queryIntentActivities(launchIntent, 0)
            .mapNotNull { it.activityInfo?.applicationInfo }
            .distinctBy { it.packageName }
            .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .filter { app ->
                runCatching {
                    ops.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, app.uid, app.packageName) == AppOpsManager.MODE_ALLOWED
                }.getOrDefault(false)
            }
            .map { app -> OverlayApp(app.packageName, pm.getApplicationLabel(app).toString()) }
            .sortedBy { it.label.lowercase() }
    }
}
