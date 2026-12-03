package com.scamguard.mobile

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.security.MessageDigest
import java.util.Locale

data class FileAssessment(
    val name: String,
    val size: Long?,
    val sha256: String?,
    val level: String,
    val title: String,
    val reasons: List<String>
)

/** Local triage only. It has no malware signature database and never uploads file bytes. */
object LocalFileAnalyzer {
    private const val MAX_BYTES = 250L * 1024L * 1024L
    private val executableExtensions = setOf("apk", "xapk", "exe", "msi", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "jar", "sh")
    private val disguised = Regex("(?i)\\.(pdf|docx?|xlsx?|jpg|jpeg|png|txt)\\.(apk|exe|msi|scr|bat|cmd|ps1|vbs|js)$")

    fun inspect(context: Context, uri: Uri): FileAssessment {
        val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                val fileName = if (nameIndex >= 0) cursor.getString(nameIndex) else null
                val size = if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) cursor.getLong(sizeIndex) else null
                (fileName ?: uri.lastPathSegment ?: "Файл") to size
            } else (uri.lastPathSegment ?: "Файл") to null
        } ?: ((uri.lastPathSegment ?: "Файл") to null)

        val digest = MessageDigest.getInstance("SHA-256")
        val header = ByteArray(8)
        var headerCount = 0
        var total = 0L
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > MAX_BYTES) return FileAssessment(name.first, name.second ?: total, null, "unknown", "Файл слишком большой для этой версии проверки", listOf("Локальная проверка ограничена 250 МБ. Файл не изменён и не отправлялся."))
                    digest.update(buffer, 0, count)
                    if (headerCount < header.size) {
                        val copyCount = minOf(header.size - headerCount, count)
                        buffer.copyInto(header, headerCount, 0, copyCount)
                        headerCount += copyCount
                    }
                }
            } ?: return FileAssessment(name.first, name.second, null, "unknown", "Не удалось прочитать файл", listOf("Откройте файл через системный выбор файлов и попробуйте ещё раз."))
        } catch (_: SecurityException) {
            return FileAssessment(name.first, name.second, null, "unknown", "Нет доступа к файлу", listOf("Android не предоставил ScamGuard разрешение прочитать этот файл."))
        } catch (_: Exception) {
            return FileAssessment(name.first, name.second, null, "unknown", "Не удалось завершить проверку", listOf("Файл мог быть перемещён или стать недоступным."))
        }

        val ext = name.first.substringAfterLast('.', "").lowercase(Locale.ROOT)
        val reasons = mutableListOf<String>()
        if (disguised.matches(name.first)) reasons += "Расширение похоже на маскировку исполняемого файла под документ или изображение."
        if (ext in executableExtensions || header.copyOfRange(0, headerCount).startsWithBytes(byteArrayOf('M'.code.toByte(), 'Z'.code.toByte()))) {
            reasons += "Это исполняемый или сценарный файл. Запускайте его только если доверяете источнику."
        }
        if (headerCount >= 4 && header[0] == 0x7f.toByte() && header[1] == 'E'.code.toByte() && header[2] == 'L'.code.toByte() && header[3] == 'F'.code.toByte()) {
            reasons += "Внутри файла обнаружен формат исполняемой программы для Linux/Android."
        }
        if (ext in setOf("docm", "xlsm", "pptm")) reasons += "Документ допускает макросы. Не включайте макросы из неизвестного источника."

        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        return when {
            reasons.size >= 2 -> FileAssessment(name.first, name.second ?: total, hash, "high", "Обнаружены признаки риска", reasons)
            reasons.isNotEmpty() -> FileAssessment(name.first, name.second ?: total, hash, "medium", "Файл требует осторожности", reasons)
            else -> FileAssessment(name.first, name.second ?: total, hash, "unknown", "Известных признаков не найдено", listOf("ScamGuard не подключён к антивирусной базе и не может подтвердить отсутствие вирусов."))
        }
    }

    private fun ByteArray.startsWithBytes(prefix: ByteArray): Boolean = size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }
}
