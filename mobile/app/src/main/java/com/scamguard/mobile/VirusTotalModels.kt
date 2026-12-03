package com.scamguard.mobile

import android.content.Context
import org.json.JSONObject

data class VirusTotalResult(
    val status: String,
    val malicious: Int = 0,
    val suspicious: Int = 0,
    val harmless: Int = 0,
    val undetected: Int = 0,
    val message: String = "",
    val reportUrl: String? = null,
    val analysisId: String? = null
) {
    val detections: Int get() = malicious + suspicious
    val total: Int get() = malicious + suspicious + harmless + undetected
}

/** Offline cache of positive VirusTotal hash matches. It stores hashes and counts, never file bytes. */
object LocalThreatDatabase {
    private const val PREFS = "local_threat_database"

    fun find(context: Context, sha256: String): VirusTotalResult? {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(sha256.lowercase(), null) ?: return null
        return runCatching {
            val json = JSONObject(raw)
            VirusTotalResult(
                status = "cached",
                malicious = json.optInt("malicious"),
                suspicious = json.optInt("suspicious"),
                harmless = json.optInt("harmless"),
                undetected = json.optInt("undetected"),
                message = "Совпадение в локальном кэше VirusTotal от ${json.optLong("checkedAt")}",
                reportUrl = "https://www.virustotal.com/gui/file/${sha256.lowercase()}"
            )
        }.getOrNull()
    }

    fun rememberPositive(context: Context, sha256: String, result: VirusTotalResult) {
        if (result.malicious + result.suspicious <= 0 || !sha256.matches(Regex("(?i)^[a-f0-9]{64}$"))) return
        val json = JSONObject().put("malicious", result.malicious).put("suspicious", result.suspicious)
            .put("harmless", result.harmless).put("undetected", result.undetected).put("checkedAt", System.currentTimeMillis())
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(sha256.lowercase(), json.toString()).apply()
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
    }
}
