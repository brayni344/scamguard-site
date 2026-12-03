package com.scamguard.mobile

import android.net.Uri
import java.net.IDN

data class RiskAssessment(
    val level: String,
    val title: String,
    val reasons: List<String>
)

object LocalRiskAnalyzer {
    private val urgent = Regex("срочно|немедленно|последн.{0,12}предупрежден|аккаунт.{0,12}заблок|карта.{0,12}заблок", RegexOption.IGNORE_CASE)
    private val secrets = Regex("код из смс|одноразов.{0,12}код|парол|пин-код|cvv|cvc|данн.{0,12}карт", RegexOption.IGNORE_CASE)
    private val money = Regex("переведите|перевод.{0,12}денег|оплатите комисси|безопасн.{0,12}сч[её]т|инвестиц.{0,12}доход", RegexOption.IGNORE_CASE)
    private val link = Regex("https?://[^\\s<>]+|www\\.[^\\s<>]+", RegexOption.IGNORE_CASE)
    private val shortener = Regex("bit\\.ly|t\\.co|tinyurl\\.com|cutt\\.ly|rb\\.gy|is\\.gd", RegexOption.IGNORE_CASE)
    private val coercion = Regex("перейдите по ссылке|подтвердите аккаунт|получите приз|выиграли|верифицируйте|срочный платеж", RegexOption.IGNORE_CASE)

    fun extractLinks(text: String): List<String> = link.findAll(text).map { it.value.trimEnd('.', ',', ')', ']', '!', '?') }.distinct().take(5).toList()

    fun inspect(text: String): RiskAssessment {
        val urls = extractLinks(text)
        val reasons = buildList {
            if (urgent.containsMatchIn(text)) add("В тексте есть срочное требование или угроза блокировки.")
            if (secrets.containsMatchIn(text)) add("У вас просят код, пароль или данные банковской карты.")
            if (money.containsMatchIn(text)) add("Сообщение побуждает срочно перевести деньги или оплатить услугу.")
            if (coercion.containsMatchIn(text)) add("Вас подталкивают перейти по ссылке или выполнить действие.")
            urls.forEach { url ->
                val urlAssessment = inspectUrl(url)
                if (urlAssessment.level == "medium" || urlAssessment.level == "high") reasons += urlAssessment.reasons
            }
        }.distinct()
        val severe = reasons.any { it.contains("код") || it.contains("пароль") || it.contains("карту") || it.contains("перевести деньги") || it.contains("подозрительный формат") }
        return when {
            severe || reasons.size >= 2 -> RiskAssessment("high", "Возможен обман", reasons)
            reasons.isNotEmpty() -> RiskAssessment("medium", "Будьте осторожны", reasons)
            urls.isNotEmpty() -> RiskAssessment("unknown", "Ссылка не подтверждена", listOf("В сообщении есть ссылка. Встроенная локальная проверка не подключена к базе угроз и не подтверждает безопасность адреса."))
            else -> RiskAssessment("unknown", "Явных признаков не найдено", listOf("Локальная эвристическая проверка не подтверждает безопасность сообщения."))
        }
    }

    /** Finds obvious URL warning signs. No match means unknown, not safe. */
    fun inspectUrl(raw: String): RiskAssessment {
        val value = if (raw.startsWith("www.", true)) "https://$raw" else raw
        val parsed = runCatching { Uri.parse(value) }.getOrNull()
        val host = parsed?.host?.trimEnd('.')
        val reasons = mutableListOf<String>()
        if (parsed == null || host.isNullOrBlank() || parsed.scheme !in setOf("http", "https")) {
            reasons += "Адрес не удалось разобрать как обычную веб-ссылку."
        } else {
            val asciiHost = runCatching { IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES) }.getOrNull().orEmpty().lowercase()
            val authority = parsed.encodedAuthority.orEmpty()
            if (authority.contains('@')) reasons += "В адресе есть данные перед символом @, которые могут скрывать настоящий домен."
            if (asciiHost.startsWith("xn--") || asciiHost.split('.').any { it.startsWith("xn--") }) reasons += "Домен использует Punycode, который иногда скрывает похожие символы."
            if (Regex("^(\\d{1,3}\\.){3}\\d{1,3}$").matches(host)) reasons += "Вместо привычного домена указан IP-адрес."
            if (shortener.containsMatchIn(host)) reasons += "Ссылка сокращена, поэтому конечный адрес не виден."
            if (host.split('.').size > 5) reasons += "У адреса необычно много уровней поддоменов."
        }
        return when {
            reasons.size >= 2 -> RiskAssessment("high", "Ссылка выглядит подозрительно", reasons)
            reasons.isNotEmpty() -> RiskAssessment("medium", "Проверьте ссылку перед открытием", reasons)
            else -> RiskAssessment("unknown", "Опасность не подтверждена", listOf("В ссылке не найдено очевидных признаков риска. Это не проверка по базе вредоносных сайтов и не доказательство безопасности."))
        }
    }
}
