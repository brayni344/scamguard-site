package com.scamguard.mobile

import android.net.Uri
import java.net.IDN

data class RiskAssessment(
    val level: String,
    val title: String,
    val reasons: List<String>,
    val destination: String? = null,
    val onlineStatus: String? = null
)

object LocalRiskAnalyzer {
    private val urgent = Regex("срочно|немедленно|последн.{0,12}предупрежден|аккаунт.{0,12}заблок|карта.{0,12}заблок", RegexOption.IGNORE_CASE)
    private val secrets = Regex("код из смс|одноразов.{0,12}код|парол|пин-код|cvv|cvc|данн.{0,12}карт", RegexOption.IGNORE_CASE)
    private val money = Regex("переведите|перевод.{0,12}денег|оплатите комисси|безопасн.{0,12}сч[её]т|инвестиц.{0,12}доход", RegexOption.IGNORE_CASE)
    private val link = Regex("https?://[^\\s<>]+|www\\.[^\\s<>]+", RegexOption.IGNORE_CASE)
    private val shortener = Regex("bit\\.ly|t\\.co|tinyurl\\.com|cutt\\.ly|rb\\.gy|is\\.gd", RegexOption.IGNORE_CASE)
    private val coercion = Regex("перейдите по ссылке|подтвердите аккаунт|получите приз|выиграли|верифицируйте|срочный платеж", RegexOption.IGNORE_CASE)
    private val knownSites = listOf(
        "music.yandex.ru" to "Яндекс Музыка", "youtube.com" to "YouTube", "youtu.be" to "YouTube",
        "twitch.tv" to "Twitch", "yandex.ru" to "Яндекс", "google.com" to "Google",
        "whatsapp.com" to "WhatsApp", "telegram.org" to "Telegram", "t.me" to "Telegram",
        "vk.com" to "ВКонтакте", "instagram.com" to "Instagram", "facebook.com" to "Facebook",
        "tiktok.com" to "TikTok", "discord.com" to "Discord"
    )

    fun extractLinks(text: String): List<String> = link.findAll(text)
        .map { it.value.trimEnd('.', ',', ')', ']', '!', '?') }
        .map { if (it.startsWith("www.", true)) "https://$it" else it }
        .distinct().take(5).toList()

    fun inspect(text: String): RiskAssessment {
        val urls = extractLinks(text)
        val reasons = buildList {
            if (urgent.containsMatchIn(text)) add("В тексте есть срочное требование или угроза блокировки.")
            if (secrets.containsMatchIn(text)) add("У вас просят код, пароль или данные банковской карты.")
            if (money.containsMatchIn(text)) add("Сообщение побуждает срочно перевести деньги или оплатить услугу.")
            if (coercion.containsMatchIn(text)) add("Вас подталкивают перейти по ссылке или выполнить действие.")
            urls.forEach { url ->
                val urlAssessment = inspectUrl(url)
                if (urlAssessment.level == "medium" || urlAssessment.level == "high") addAll(urlAssessment.reasons)
            }
        }.distinct()
        val severe = reasons.any { it.contains("код") || it.contains("пароль") || it.contains("карту") || it.contains("перевести деньги") || it.contains("подозрительный формат") }
        val firstUrl = urls.firstOrNull()?.let(::inspectUrl)
        return when {
            severe || reasons.size >= 2 -> RiskAssessment("high", "Возможен обман", reasons, firstUrl?.destination)
            reasons.isNotEmpty() -> RiskAssessment("medium", "Будьте осторожны", reasons, firstUrl?.destination)
            urls.isNotEmpty() -> RiskAssessment("unknown", "Ссылка ожидает проверки", listOf("Локальные правила не нашли явных признаков риска. Для сверки со списками угроз включите онлайн-проверку ссылок."), firstUrl?.destination)
            else -> RiskAssessment("unknown", "Явных признаков не найдено", listOf("Проверка текста выполняется по локальным правилам и не подтверждает безопасность сообщения."))
        }
    }

    /** Finds obvious URL warning signs. No match means unknown, not safe. */
    fun inspectUrl(raw: String): RiskAssessment {
        val value = if (raw.startsWith("www.", true)) "https://$raw" else raw
        val parsed = runCatching { Uri.parse(value) }.getOrNull()
        val host = parsed?.host?.trimEnd('.')
        val reasons = mutableListOf<String>()
        var destination: String? = null
        if (parsed == null || host.isNullOrBlank() || parsed.scheme !in setOf("http", "https")) {
            reasons += "Адрес не удалось разобрать как обычную веб-ссылку."
        } else {
            val asciiHost = runCatching { IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES) }.getOrNull().orEmpty().lowercase()
            destination = describeSite(asciiHost)
            val authority = parsed.encodedAuthority.orEmpty()
            if (authority.contains('@')) reasons += "В адресе есть данные перед символом @, которые могут скрывать настоящий домен."
            if (asciiHost.startsWith("xn--") || asciiHost.split('.').any { it.startsWith("xn--") }) reasons += "Домен использует Punycode, который иногда скрывает похожие символы."
            if (Regex("^(\\d{1,3}\\.){3}\\d{1,3}$").matches(host)) reasons += "Вместо привычного домена указан IP-адрес."
            if (shortener.containsMatchIn(host)) reasons += "Ссылка сокращена, поэтому конечный адрес не виден."
            if (host.split('.').size > 5) reasons += "У адреса необычно много уровней поддоменов."
            val fakeBrand = knownSites.firstOrNull { (official, _) -> asciiHost.contains(official.substringBeforeLast('.')) && !isUnder(asciiHost, official) }
            if (fakeBrand != null) reasons += "Домен содержит название ${fakeBrand.second}, но адрес не принадлежит официальному домену ${fakeBrand.first}."
            if (parsed.scheme == "http") reasons += "Соединение использует HTTP без шифрования. Не вводите на такой странице пароли или платёжные данные."
            if (listOf(".apk", ".exe", ".msi", ".scr").any { parsed.path.orEmpty().lowercase().endsWith(it) }) reasons += "Ссылка ведёт на скачивание исполняемого файла."
        }
        return when {
            reasons.any { it.startsWith("Домен содержит название") || it.startsWith("В адресе есть данные") } || reasons.size >= 3 -> RiskAssessment("high", "Ссылка выглядит подозрительно", reasons, destination)
            reasons.isNotEmpty() -> RiskAssessment("medium", "Проверьте ссылку перед открытием", reasons, destination)
            else -> RiskAssessment("unknown", "Ссылка ожидает онлайн-проверки", listOf("Локальные признаки риска не найдены. Это не подтверждает безопасность адреса."), destination)
        }
    }

    fun describeSite(asciiHost: String): String {
        val host = asciiHost.trimEnd('.').lowercase()
        val known = knownSites.firstOrNull { isUnder(host, it.first) }
        val domain = known?.first ?: registrableDomain(host)
        val visible = runCatching { IDN.toUnicode(domain) }.getOrDefault(domain)
        val domainLabel = if (visible != domain) "$visible ($domain)" else domain
        return if (known != null) "${known.second} ($domainLabel)" else domainLabel
    }

    fun applySafeBrowsing(local: RiskAssessment, verdict: SafeBrowsingVerdict): RiskAssessment {
        val threatNames = verdict.threatTypes.mapNotNull {
            when (it) {
                "MALWARE" -> "вредоносное ПО"
                "SOCIAL_ENGINEERING" -> "фишинг или социальная инженерия"
                "UNWANTED_SOFTWARE" -> "нежелательное ПО"
                "POTENTIALLY_HARMFUL_APPLICATION" -> "потенциально опасное приложение"
                else -> null
            }
        }.distinct()
        return when (verdict.status) {
            "threat" -> local.copy(level = "high", title = "Google обнаружил опасную ссылку",
                reasons = (local.reasons + "Google Safe Browsing отметил адрес как ${threatNames.joinToString().ifBlank { "угрозу" }}.").distinct(),
                onlineStatus = "Найдена в базе угроз")
            "no_match" -> if (local.level == "high" || local.level == "medium") local.copy(
                reasons = (local.reasons + "В Google Safe Browsing совпадений не найдено, но локальные признаки риска остаются.").distinct(),
                onlineStatus = "Совпадений в базе не найдено") else local.copy(level = "low",
                title = "В проверенной базе угроз совпадений нет",
                reasons = listOf("Проверен адрес сайта, не всё его содержимое. Отсутствие совпадений не гарантирует безопасность."),
                onlineStatus = "Совпадений в базе не найдено")
            else -> if (local.level == "high" || local.level == "medium") local.copy(
                reasons = (local.reasons + verdict.message.ifBlank { "Google Safe Browsing сейчас не ответил." }).distinct(),
                onlineStatus = "Онлайн-проверка недоступна") else local.copy(level = "unknown",
                title = "Не удалось проверить базу угроз",
                reasons = listOf(verdict.message.ifBlank { "Google Safe Browsing сейчас не ответил. Не считайте ссылку безопасной." }),
                onlineStatus = "Онлайн-проверка недоступна")
        }
    }

    private fun isUnder(host: String, domain: String) = host == domain || host.endsWith(".$domain")

    private fun registrableDomain(host: String): String {
        val parts = host.split('.').filter(String::isNotBlank)
        if (parts.size <= 2) return host
        val knownTwoPartSuffixes = setOf("co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.kz", "co.kz", "com.tr")
        val suffix = parts.takeLast(2).joinToString(".")
        return parts.takeLast(if (suffix in knownTwoPartSuffixes) 3 else 2).joinToString(".")
    }
}
