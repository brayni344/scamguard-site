package com.scamguard.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.security.MessageDigest

class ScamGuardNotificationListener : NotificationListenerService() {
    override fun onNotificationPosted(sbn: StatusBarNotification) {
        if (sbn.packageName == packageName) return
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        val scanMessages = prefs.getBoolean("scan_messages", false)
        val scanLinks = prefs.getBoolean("scan_notification_links", false)
        if (!scanMessages && !scanLinks) return

        val notification = sbn.notification ?: return
        val extras = notification.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty().take(180)
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        val singleText = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val textLines = extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES).orEmpty()
        val text = buildString {
            when {
                bigText.isNotBlank() -> append(bigText)
                singleText.isNotBlank() -> append(singleText)
                else -> textLines.forEach { append(" ").append(it) }
            }
        }.trim().take(1500)
        if (title.isBlank() && text.isBlank()) return

        val source = runCatching { packageManager.getApplicationLabel(packageManager.getApplicationInfo(sbn.packageName, 0)).toString() }
            .getOrDefault("Уведомление")
        val messageLike = notification.category == Notification.CATEGORY_MESSAGE || extras.containsKey(Notification.EXTRA_MESSAGES)

        if (scanMessages && messageLike) {
            val assessment = LocalRiskAnalyzer.inspect("$title\n$text")
            LocalVault.add(this, ScanEvent(kind = "message", source = source, title = assessment.title,
                content = listOf(title, text).filter(String::isNotBlank).joinToString("\n"), level = assessment.level,
                dedupeKey = notificationDedupeKey(sbn, "message", title, text)))
            if (assessment.level == "high" || assessment.level == "medium") showWarning(source, assessment.title, assessment.reasons.firstOrNull().orEmpty())
        }

        // For non-message notifications only URLs are analyzed and stored; other notification text is discarded.
        if (scanLinks) {
            val urls = LocalRiskAnalyzer.extractLinks("$title\n$text")
            if (urls.isNotEmpty() && prefs.getBoolean("google_link_check", false)) {
                Thread {
                    val online = SafeBrowsingClient.checkUrls(this, urls)
                    urls.forEach { url ->
                        val local = LocalRiskAnalyzer.inspectUrl(url)
                        val verdict = online[url] ?: SafeBrowsingVerdict("unavailable", message = "Для этого адреса результат базы не получен.")
                        val assessment = LocalRiskAnalyzer.applySafeBrowsing(local, verdict)
                        val details = buildString {
                            append("Адрес сайта: ").append(assessment.destination ?: "не удалось определить")
                            append("\nСсылка: ").append(url)
                            assessment.onlineStatus?.let { append("\nБаза угроз: ").append(it) }
                            assessment.reasons.forEach { append("\n• ").append(it) }
                        }.take(1500)
                        LocalVault.add(this, ScanEvent(kind = "link", source = source, title = assessment.title,
                            content = details, level = assessment.level,
                            dedupeKey = notificationDedupeKey(sbn, "link", title, url)))
                        if (assessment.level == "high" || assessment.level == "medium") {
                            showWarning(source, assessment.title, "${assessment.destination.orEmpty()} · ${assessment.reasons.firstOrNull().orEmpty()}")
                        }
                    }
                }.apply { isDaemon = true; start() }
            } else urls.forEach { url ->
                val assessment = LocalRiskAnalyzer.inspectUrl(url)
                val details = buildString {
                    append("Адрес сайта: ").append(assessment.destination ?: "не удалось определить")
                    append("\nСсылка: ").append(url)
                    append("\nОнлайн-проверка Google Safe Browsing выключена.")
                    assessment.reasons.forEach { append("\n• ").append(it) }
                }.take(1500)
                LocalVault.add(this, ScanEvent(kind = "link", source = source, title = assessment.title,
                    content = details, level = assessment.level,
                    dedupeKey = notificationDedupeKey(sbn, "link", title, url)))
                if (assessment.level == "high" || assessment.level == "medium") {
                    showWarning(source, assessment.title, "${assessment.destination.orEmpty()} · ${assessment.reasons.firstOrNull().orEmpty()}")
                }
            }
        }
    }

    private fun notificationDedupeKey(sbn: StatusBarNotification, kind: String, title: String, content: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest("${sbn.packageName}|${sbn.key}|$kind|${title.trim()}|${content.trim()}".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun showWarning(source: String, title: String, reason: String) {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel("scan-warnings", "Предупреждения ScamGuard", NotificationManager.IMPORTANCE_HIGH))
        }
        val openApp = PendingIntent.getActivity(this, 2401, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, "scan-warnings") else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        runCatching {
            manager.notify((source + title + reason).hashCode(), builder
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("ScamGuard: $title")
                .setContentText("$source · ${reason.take(100)}")
                .setStyle(Notification.BigTextStyle().bigText("$source\n$reason\nНе открывайте ссылку, пока не проверите её самостоятельно."))
                .setContentIntent(openApp)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .build())
        }
    }
}
