package com.scamguard.mobile

import android.content.Context
import android.net.Uri
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Calls only this project's Cloudflare Pages Functions; the VirusTotal API key stays server-side. */
object VirusTotalClient {
    private const val BASE = "https://scamguard-site.pages.dev/api/virustotal"
    const val MAX_UPLOAD_BYTES = 20L * 1024L * 1024L

    fun lookup(sha256: String): VirusTotalResult = runCatching {
        val connection = open("$BASE/report", "POST")
        connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
        connection.doOutput = true
        connection.outputStream.use { it.write(JSONObject().put("sha256", sha256).toString().toByteArray(Charsets.UTF_8)) }
        parseResponse(connection)
    }.getOrElse { VirusTotalResult("unavailable", message = "VirusTotal не ответил. Локальная проверка завершена.") }

    fun uploadAndWait(context: Context, uri: Uri, name: String, size: Long?): VirusTotalResult {
        if (size == null || size <= 0L) return VirusTotalResult("too_large", message = "Не удалось определить размер файла для передачи.")
        if (size > MAX_UPLOAD_BYTES) return VirusTotalResult("too_large", message = "Передача в VirusTotal ограничена 20 МБ. Файл не отправлен.")
        val submitted = runCatching {
            val connection = open("$BASE/submit", "POST")
            connection.setRequestProperty("Content-Type", "application/octet-stream")
            connection.setRequestProperty("X-File-Name", URLEncoder.encode(name.take(150), "UTF-8"))
            connection.setFixedLengthStreamingMode(size)
            connection.doOutput = true
            val input = context.contentResolver.openInputStream(uri)
                ?: return VirusTotalResult("unavailable", message = "Android не дал повторно прочитать файл; он не отправлен.")
            input.use { source -> connection.outputStream.use { target -> source.copyTo(target, 64 * 1024) } }
            parseResponse(connection)
        }.getOrElse { return VirusTotalResult("unavailable", message = "Не удалось отправить файл в VirusTotal.") }
        val id = submitted.analysisId ?: return submitted
        var latest = submitted
        repeat(6) {
            if (it > 0) Thread.sleep(2500)
            latest = runCatching {
                val connection = open("$BASE/analysis", "POST")
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                connection.doOutput = true
                connection.outputStream.use { it.write(JSONObject().put("analysisId", id).toString().toByteArray(Charsets.UTF_8)) }
                parseResponse(connection)
            }
                .getOrElse { VirusTotalResult("processing", analysisId = id, message = "Файл отправлен; анализ ещё выполняется.") }
            if (latest.status != "processing") return latest
        }
        return latest.copy(message = "VirusTotal принял файл, но анализ ещё не завершён. Повтори проверку позже.")
    }

    private fun open(address: String, method: String): HttpURLConnection = (URL(address).openConnection() as HttpURLConnection).apply {
        requestMethod = method
        connectTimeout = 12_000
        readTimeout = 20_000
        setRequestProperty("Accept", "application/json")
        useCaches = false
    }

    private fun parseResponse(connection: HttpURLConnection): VirusTotalResult {
        val statusCode = connection.responseCode
        val stream = if (statusCode in 200..299) connection.inputStream else connection.errorStream
        val body = stream?.use { readText(it) }.orEmpty()
        val json = runCatching { JSONObject(body) }.getOrNull()
        connection.disconnect()
        if (json == null) return VirusTotalResult("unavailable", message = "Ответ сервера VirusTotal не распознан.")
        val status = json.optString("status", "unavailable")
        val message = json.optString("message", "")
        val analysisId = json.optString("analysisId").takeIf(String::isNotBlank)
        val result = VirusTotalResult(status, json.optInt("malicious"), json.optInt("suspicious"),
            json.optInt("harmless"), json.optInt("undetected"), message,
            json.optString("reportUrl").takeIf(String::isNotBlank), analysisId)
        if (statusCode !in 200..299 && status == "unavailable" && result.message.isBlank()) {
            return result.copy(message = "Онлайн-проверка недоступна. Проверь настройку VIRUSTOTAL_API_KEY в Cloudflare.")
        }
        return result
    }

    private fun readText(input: InputStream): String = BufferedReader(InputStreamReader(input, Charsets.UTF_8)).use { it.readText() }
}
