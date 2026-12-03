package com.scamguard.mobile

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.security.MessageDigest
import java.util.Locale

data class FileAssessment(
    val name: String,
    val size: Long?,
    val sha256: String?,
    val level: String,
    val title: String,
    val reasons: List<String>,
    val virusTotal: VirusTotalResult? = null
)

/** Local triage. Manifest flags are behavioral indicators, not proof of malware. */
object LocalFileAnalyzer {
    private const val MAX_BYTES = 250L * 1024L * 1024L
    private val executableExtensions = setOf("apk", "xapk", "exe", "msi", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "jar", "sh")
    private val disguised = Regex("(?i)\\.(pdf|docx?|xlsx?|jpg|jpeg|png|txt)\\.(apk|exe|msi|scr|bat|cmd|ps1|vbs|js)$")
    private val eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*".toByteArray(Charsets.US_ASCII)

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
        var eicarDetected = false
        var tail = ByteArray(0)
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
                    if (!eicarDetected) {
                        val inspect = tail + buffer.copyOf(count)
                        eicarDetected = inspect.containsSequence(eicar)
                        tail = inspect.takeLast(eicar.size - 1).toByteArray()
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
        if (eicarDetected) reasons += "Найдена тестовая сигнатура EICAR. Это стандартный безопасный антивирусный тестовый файл, не настоящий вирус."
        if (disguised.matches(name.first)) reasons += "Расширение похоже на маскировку исполняемого файла под документ или изображение."
        if (ext in executableExtensions || header.copyOfRange(0, headerCount).startsWithBytes(byteArrayOf('M'.code.toByte(), 'Z'.code.toByte()))) {
            reasons += "Это исполняемый или сценарный файл. Запускайте его только если доверяете источнику."
        }
        if (headerCount >= 4 && header[0] == 0x7f.toByte() && header[1] == 'E'.code.toByte() && header[2] == 'L'.code.toByte() && header[3] == 'F'.code.toByte()) {
            reasons += "Внутри файла обнаружен формат исполняемой программы для Linux/Android."
        }
        if (ext in setOf("docm", "xlsm", "pptm")) reasons += "Документ допускает макросы. Не включайте макросы из неизвестного источника."

        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        val cachedThreat = LocalThreatDatabase.find(context, hash)
        if (cachedThreat != null) reasons += "SHA-256 ранее найден в локальной базе совпадений VirusTotal (${cachedThreat.detections} срабатываний)."
        val manifestFlags = if (ext == "apk") apkManifestIndicators(context, uri) else emptyList()
        reasons.addAll(manifestFlags)
        return when {
            cachedThreat != null -> FileAssessment(name.first, name.second ?: total, hash, "high", "Известное совпадение в локальной базе", reasons, cachedThreat)
            disguised.matches(name.first) || manifestFlags.size >= 3 -> FileAssessment(name.first, name.second ?: total, hash, "high", "Обнаружены несколько признаков риска", reasons)
            eicarDetected -> FileAssessment(name.first, name.second ?: total, hash, "medium", "Обнаружена тестовая сигнатура EICAR", reasons)
            reasons.isNotEmpty() -> FileAssessment(name.first, name.second ?: total, hash, "medium", "Файл требует осторожности", reasons)
            else -> FileAssessment(name.first, name.second ?: total, hash, "unknown", "Известных признаков не найдено", listOf("ScamGuard не подключён к антивирусной базе и не может подтвердить отсутствие вирусов."))
        }
    }

    @Suppress("DEPRECATION")
    private fun apkManifestIndicators(context: Context, uri: Uri): List<String> {
        val temp = File(context.cacheDir, "scan-${System.nanoTime()}.apk")
        return try {
            context.contentResolver.openInputStream(uri)?.use { input -> temp.outputStream().use { output -> input.copyTo(output) } }
                ?: return listOf("Не удалось прочитать манифест APK.")
            val info = context.packageManager.getPackageArchiveInfo(temp.absolutePath,
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES)
                ?: return listOf("Android не смог разобрать APK-манифест; содержимое не запускалось.")
            val permissions = info.requestedPermissions.orEmpty().toSet()
            val indicators = mutableListOf<String>()
            val sensitive = setOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS"
            )
            val matched = permissions.intersect(sensitive)
            if (info.services.orEmpty().any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }) {
                indicators += "В APK есть служба специальных возможностей; такой доступ очень чувствителен и должен быть объясним назначением приложения."
            }
            if ("android.permission.SYSTEM_ALERT_WINDOW" in matched) indicators += "Просит отображение поверх окон; так могут работать и законные приложения, и рекламные окна."
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in matched) indicators += "Просит устанавливать другие APK; проверьте, ожидаема ли эта функция."
            if ("android.permission.RECEIVE_BOOT_COMPLETED" in matched) indicators += "Просит запуск при старте телефона; в сочетании с другими признаками требует внимания."
            if ("android.permission.READ_SMS" in matched || "android.permission.SEND_SMS" in matched) indicators += "Запрашивает доступ к SMS; проверьте, нужен ли он приложению."
            if (matched.size >= 2) indicators += "В манифесте обнаружено несколько чувствительных разрешений (${matched.size}); это эвристика, а не подтверждение трояна."
            indicators
        } catch (_: Exception) {
            listOf("Не удалось проверить манифест APK локально.")
        } finally { temp.delete() }
    }

    private fun ByteArray.startsWithBytes(prefix: ByteArray): Boolean = size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }
    private fun ByteArray.containsSequence(sequence: ByteArray): Boolean = size >= sequence.size && (0..size - sequence.size).any { start ->
        sequence.indices.all { index -> this[start + index] == sequence[index] }
    }
}
