package com.scamguard.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.Manifest
import android.content.pm.PackageManager
import android.provider.ContactsContract
import android.net.Uri
import android.telecom.Call
import android.telecom.CallScreeningService

class ScamGuardCallScreeningService : CallScreeningService() {
    override fun onScreenCall(callDetails: Call.Details) {
        val number = callDetails.handle?.schemeSpecificPart.orEmpty()
        val incoming = callDetails.callDirection == Call.Details.DIRECTION_INCOMING
        if (number.isBlank()) {
            if (incoming) respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        val knownSpam = LocalVault.isMarkedSpam(this, number)
        val block = incoming && knownSpam && getSharedPreferences("settings", MODE_PRIVATE).getBoolean("auto_block", false)
        if (incoming) {
            val response = CallResponse.Builder()
                .setDisallowCall(block)
                .setRejectCall(block)
                .setSkipCallLog(false)
                .setSkipNotification(false)
                .build()
            respondToCall(callDetails, response)
        }

        Thread {
            val contactName = findContactName(number)
            val title = when {
                block -> "Звонок от номера из вашего списка спама"
                knownSpam -> "Вы отмечали этот номер как спам"
                contactName != null -> contactName
                else -> "Неизвестный номер"
            }
            LocalVault.add(this, ScanEvent(kind = "call", source = if (incoming) "Входящий звонок" else "Исходящий звонок",
                title = title, content = number, identifier = number,
                level = if (knownSpam) "high" else if (contactName != null) "contact" else "unknown",
                verdict = if (knownSpam) "spam" else if (contactName != null) "contact" else "unknown"))
            if (incoming) showCallerNotice(number, title)
        }.start()
    }

    private fun findContactName(number: String): String? {
        if (checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return null
        val lookup = Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI, Uri.encode(number))
        return runCatching {
            contentResolver.query(lookup, arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0)?.takeIf(String::isNotBlank) else null
            }
        }.getOrNull()
    }

    private fun showCallerNotice(number: String, title: String) {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel("caller-id", "Определение звонков", NotificationManager.IMPORTANCE_LOW))
        }
        val notification = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, "caller-id")
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }.setSmallIcon(android.R.drawable.sym_call_incoming)
            .setContentTitle("ScamGuard: $title")
            .setContentText(number)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .build()
        runCatching { manager.notify(number.hashCode(), notification) }
    }
}
