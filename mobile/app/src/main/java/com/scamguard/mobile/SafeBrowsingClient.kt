package com.scamguard.mobile

import android.content.Context
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class SafeBrowsingVerdict(
    val status: String,
    val threatTypes: List<String> = emptyList(),
    val message: String = ""
)

/** Sends URLs only (never notification text) to the site's Cloudflare proxy when the user opts in. */
object SafeBrowsingClient {
    private const val ENDPOINT = "https://scamguard-site.pages.dev/api/check-url"
    private const val PREFS = "safe_browsing_url_cache"
    private const val CACHE_TTL_MS = 6L * 60L * 60L * 1000L

    fun checkUrls(context: Context, urls: List<String>): Map<String, SafeBrowsingVerdict> {
        val unique = urls.distinct().take(5)
        if (unique.isEmpty()) return emptyMap()
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val results = linkedMapOf<String, SafeBrowsingVerdict>()
        val missing = mutableListOf<String>()
        unique.forEach { url ->
            val saved = prefs.getString(keyFor(url), null)
            val cached = runCatching { JSONObject(saved ?: "") }.getOrNull()
            if (cached != null && now - cached.optLong("time") < CACHE_TTL_MS) {
                results[url] = SafeBrowsingVerdict(cached.optString("status", "unavailable"),
                    cached.optJSONArray("types")?.let { array -> (0 until array.length()).map { array.optString(it) } }.orEmpty())
            } else missing += url
        }
        if (missing.isEmpty()) return results

        val fetched = runCatching {
            val connection = (URL(ENDPOINT).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 10_000
                readTimeout = 12_000
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                doOutput = true
            }
            val body = JSONObject().put("urls", org.json.JSONArray(missing)).toString()
            connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.use { input -> BufferedReader(InputStreamReader(input, Charsets.UTF_8)).readText() }.orEmpty()
            connection.disconnect()
            val json = JSONObject(responseText)
            if (code !in 200..299) {
                val message = when (json.optString("error")) {
                    "api_not_configured", "api_not_enabled" -> "Google Safe Browsing не включён в Google Cloud для проекта сайта."
                    "api_key_invalid", "api_key_restricted", "request_rejected", "permission_denied" -> "Google Safe Browsing отклонил API-ключ или запрос."
                    "quota_exceeded" -> "Лимит Google Safe Browsing исчерпан."
                    else -> "Google Safe Browsing временно недоступен."
                }
                missing.associateWith { SafeBrowsingVerdict("unavailable", message = message) }
            } else if (json.optString("status") == "batch") {
                val array = json.optJSONArray("results")
                buildMap {
                    if (array != null) for (index in 0 until array.length()) {
                        val item = array.optJSONObject(index) ?: continue
                        val url = missing.getOrNull(index) ?: item.optString("url")
                        val types = item.optJSONArray("threatTypes")?.let { values -> (0 until values.length()).map { values.optString(it) } }.orEmpty()
                        put(url, SafeBrowsingVerdict(item.optString("status", "unavailable"), types))
                    }
                }
            } else {
                val status = json.optString("status", "unavailable")
                val types = json.optJSONArray("threatTypes")?.let { array -> (0 until array.length()).map { array.optString(it) } }.orEmpty()
                missing.associateWith { SafeBrowsingVerdict(status, types) }
            }
        }.getOrElse { missing.associateWith { SafeBrowsingVerdict("unavailable", message = "Не удалось связаться с базой угроз.") } }

        fetched.forEach { (url, verdict) ->
            results[url] = verdict
            if (verdict.status == "threat" || verdict.status == "no_match") {
                val types = org.json.JSONArray().apply { verdict.threatTypes.forEach { put(it) } }
                prefs.edit().putString(keyFor(url), JSONObject().put("status", verdict.status).put("types", types).put("time", now).toString()).apply()
            }
        }
        return results
    }

    fun clear(context: Context) { context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply() }

    private fun keyFor(url: String): String = MessageDigest.getInstance("SHA-256")
        .digest(url.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
}
