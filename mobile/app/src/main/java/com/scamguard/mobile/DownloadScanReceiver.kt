package com.scamguard.mobile

import android.app.DownloadManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import java.util.Locale

/** Scans executable downloads reported by Android's DownloadManager. Browser-private downloads may not be visible here. */
class DownloadScanReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != DownloadManager.ACTION_DOWNLOAD_COMPLETE) return
        if (!context.getSharedPreferences("settings", Context.MODE_PRIVATE).getBoolean("scan_downloads", true)) return
        val id = intent.getLongExtra(DownloadManager.EXTRA_DOWNLOAD_ID, -1L)
        if (id < 0L) return

        val pending = goAsync()
        Thread {
            try {
                scanDownload(context.applicationContext, id)
            } catch (_: Exception) {
                showResult(context, "Загрузка завершена", "Android не дал ScamGuard прочитать файл. Открой его через выбор файла в приложении.")
            } finally {
                pending.finish()
            }
        }.apply { isDaemon = true; start() }
    }

    private fun scanDownload(context: Context, id: Long) {
        val manager = context.getSystemService(DownloadManager::class.java)
        val uri = manager.getUriForDownloadedFile(id)
        if (uri == null) return
        val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        } ?: uri.lastPathSegment.orEmpty()
        val extension = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        if (extension !in setOf("apk", "xapk", "apks", "aab", "exe", "msi", "jar", "dex", "bat", "cmd", "scr", "ps1", "vbs")) return

        var result = LocalFileAnalyzer.inspect(context, uri)
        val settings = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        if (settings.getBoolean("virustotal_enabled", false) && result.sha256 != null) {
            val vt = VirusTotalClient.lookup(result.sha256)
            if (vt.status == "found" && vt.detections > 0) LocalThreatDatabase.rememberPositive(context, result.sha256, vt)
            result = if (vt.status == "found" && vt.detections > 0) result.copy(virusTotal = vt, level = "high", title = "VirusTotal обнаружил совпадения") else result.copy(virusTotal = vt)
        }
        val details = buildString {
            append(result.reasons.joinToString(" "))
            result.virusTotal?.let { append(" Онлайн-база VirusTotal: ").append(
                if (it.status == "found" && it.detections > 0) "${it.detections} срабатываний."
                else if (it.status == "found") "совпадений не найдено, но безопасность не подтверждена."
                else it.message
            ) }
        }.take(900)
        LocalVault.add(context, ScanEvent(
            kind = "download",
            source = name,
            title = result.title,
            content = (details + " Автоматическая локальная проверка не заменяет антивирусную базу.").trim().take(1200),
            level = result.level
        ))
        showResult(context, "Загрузка проверена: ${result.title}", "$name · ${details.ifBlank { "Результат сохранён в ScamGuard." }}")
    }

    private fun showResult(context: Context, title: String, text: String) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel("download-scans", "Проверка загрузок", NotificationManager.IMPORTANCE_DEFAULT))
        }
        val open = PendingIntent.getActivity(context, 7402, Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(context, "download-scans") else {
            @Suppress("DEPRECATION")
            Notification.Builder(context)
        }
        runCatching {
            manager.notify(7402, builder.setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(title)
                .setContentText(text.take(150))
                .setStyle(Notification.BigTextStyle().bigText("$text\n\nScamGuard проверяет локальные признаки и не может доказать, что файл не содержит вирусов."))
                .setContentIntent(open)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .build())
        }
    }
}
