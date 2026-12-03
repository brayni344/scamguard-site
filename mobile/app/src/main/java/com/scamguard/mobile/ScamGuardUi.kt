package com.scamguard.mobile

import android.Manifest
import android.app.role.RoleManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Call
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.InsertDriveFile
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.MarkEmailUnread
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.PhoneInTalk
import androidx.compose.material.icons.outlined.PrivacyTip
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Sms
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Divider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val Ink = Color(0xFF07111D)
private val Panel = Color(0xFF0E1D2A)
private val PanelRaised = Color(0xFF142634)
private val Border = Color(0xFF233A49)
private val Teal = Color(0xFF7DE1C0)
private val TealDark = Color(0xFF16443A)
private val TextMain = Color(0xFFE6F0F3)
private val TextSoft = Color(0xFF9CB1BD)
private val Amber = Color(0xFFF0C66B)
private val Red = Color(0xFFFF8992)

private enum class Destination(val title: String) { Home("Обзор"), Events("События"), Protection("Защита") }

@Suppress("DEPRECATION")
private fun Intent.sharedStreamUri(): Uri? = if (Build.VERSION.SDK_INT >= 33) {
    getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
} else {
    getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
}

@Composable
fun ScamGuardRoot(activity: ComponentActivity, refreshKey: Int, incomingIntent: Intent?) {
    val context = LocalContext.current
    val events = remember { mutableStateListOf<ScanEvent>() }
    val coroutineScope = rememberCoroutineScope()
    var screen by remember { mutableStateOf(Destination.Home) }
    var privacyOpen by remember { mutableStateOf(false) }
    var notificationAccess by remember { mutableStateOf(hasNotificationListenerAccess(context)) }
    var callRole by remember { mutableStateOf(hasCallScreeningRole(context)) }
    var scanMessages by remember { mutableStateOf(context.getSharedPreferences("settings", 0).getBoolean("scan_messages", false)) }
    var scanNotificationLinks by remember { mutableStateOf(context.getSharedPreferences("settings", 0).getBoolean("scan_notification_links", false)) }
    var googleLinkCheck by remember { mutableStateOf(context.getSharedPreferences("settings", 0).getBoolean("google_link_check", false)) }
    var scanDownloads by remember { mutableStateOf(context.getSharedPreferences("settings", 0).getBoolean("scan_downloads", true)) }
    var virusTotalEnabled by remember { mutableStateOf(context.getSharedPreferences("settings", 0).getBoolean("virustotal_enabled", false)) }
    var autoBlock by remember { mutableStateOf(context.getSharedPreferences("settings", 0).getBoolean("auto_block", false)) }
    var notificationPermission by remember { mutableStateOf(Build.VERSION.SDK_INT < 33 || activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == android.content.pm.PackageManager.PERMISSION_GRANTED) }
    var contactPermission by remember { mutableStateOf(activity.checkSelfPermission(Manifest.permission.READ_CONTACTS) == android.content.pm.PackageManager.PERMISSION_GRANTED) }
    var sampleText by remember { mutableStateOf("") }
    var sampleResult by remember { mutableStateOf<RiskAssessment?>(null) }
    var fileAssessment by remember { mutableStateOf<FileAssessment?>(null) }
    var scanningFile by remember { mutableStateOf(false) }
    var checkingLinks by remember { mutableStateOf(false) }
    var virusTotalBusy by remember { mutableStateOf(false) }
    var pendingUpload by remember { mutableStateOf(false) }
    var scannedUri by remember { mutableStateOf<Uri?>(null) }

    fun refresh() {
        notificationAccess = hasNotificationListenerAccess(context)
        callRole = hasCallScreeningRole(context)
        scanMessages = context.getSharedPreferences("settings", 0).getBoolean("scan_messages", false)
        scanNotificationLinks = context.getSharedPreferences("settings", 0).getBoolean("scan_notification_links", false)
        googleLinkCheck = context.getSharedPreferences("settings", 0).getBoolean("google_link_check", false)
        scanDownloads = context.getSharedPreferences("settings", 0).getBoolean("scan_downloads", true)
        autoBlock = context.getSharedPreferences("settings", 0).getBoolean("auto_block", false)
        notificationPermission = Build.VERSION.SDK_INT < 33 || activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == android.content.pm.PackageManager.PERMISSION_GRANTED
        contactPermission = activity.checkSelfPermission(Manifest.permission.READ_CONTACTS) == android.content.pm.PackageManager.PERMISSION_GRANTED
        events.clear(); events.addAll(LocalVault.events(context))
    }

    fun scanFile(uri: Uri) {
        scanningFile = true
        scannedUri = uri
        fileAssessment = null
        coroutineScope.launch {
            var result = withContext(Dispatchers.IO) { LocalFileAnalyzer.inspect(context, uri) }
            fileAssessment = result
            scanningFile = false
            if (virusTotalEnabled && result.sha256 != null) {
                virusTotalBusy = true
                val vt = withContext(Dispatchers.IO) { VirusTotalClient.lookup(result.sha256!!) }
                if (vt.status == "found" && vt.detections > 0) LocalThreatDatabase.rememberPositive(context, result.sha256!!, vt)
                result = if (vt.status == "found" && vt.detections > 0) result.copy(virusTotal = vt, level = "high", title = "VirusTotal обнаружил совпадения") else result.copy(virusTotal = vt)
                fileAssessment = result
                virusTotalBusy = false
            }
            val details = buildString {
                result.reasons.forEach { append("• ").append(it).append("\n") }
                result.sha256?.let { append("SHA-256: ").append(it) }
            }.trim().take(1500)
            LocalVault.add(context, ScanEvent(kind = "file", source = result.name, title = result.title,
                content = details, level = result.level))
            refresh()
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        notificationPermission = granted
    }
    val contactsPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        contactPermission = granted
    }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { refresh() }
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> uri?.let(::scanFile) }

    LaunchedEffect(refreshKey) { refresh() }
    LaunchedEffect(incomingIntent) {
        val received = incomingIntent ?: return@LaunchedEffect
        val sharedUri = when (received.action) {
            Intent.ACTION_VIEW -> received.data
            Intent.ACTION_SEND -> received.sharedStreamUri()
            else -> null
        }
        if (sharedUri != null) {
            screen = Destination.Home
            scanFile(sharedUri)
        } else if (received.action == Intent.ACTION_SEND) {
            val sharedText = received.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty()
            if (sharedText.isNotBlank()) {
                screen = Destination.Home
                sampleText = sharedText
                sampleResult = LocalRiskAnalyzer.inspect(sharedText)
                val result = sampleResult!!
                LocalVault.add(context, ScanEvent(kind = "link", source = "Ссылка из другого приложения", title = result.title,
                    content = sharedText.take(1500), level = result.level))
                refresh()
            }
        }
    }
    androidx.activity.compose.BackHandler(enabled = privacyOpen || screen != Destination.Home) {
        if (privacyOpen) privacyOpen = false else screen = Destination.Home
    }

    MaterialTheme {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = Ink,
            contentWindowInsets = WindowInsets.statusBars,
            bottomBar = {
                NavigationBar(containerColor = Panel, windowInsets = WindowInsets.navigationBars) {
                    Destination.entries.forEach { destination ->
                        val icon = when (destination) {
                            Destination.Home -> Icons.Outlined.Shield
                            Destination.Events -> Icons.Outlined.History
                            Destination.Protection -> Icons.Outlined.Security
                        }
                        NavigationBarItem(
                            selected = screen == destination,
                            onClick = { privacyOpen = false; screen = destination },
                            icon = { Icon(icon, contentDescription = null) },
                            label = { Text(destination.title, fontSize = 11.sp) },
                            colors = NavigationBarItemDefaults.colors(selectedIconColor = Teal, selectedTextColor = Teal,
                                indicatorColor = TealDark, unselectedIconColor = TextSoft, unselectedTextColor = TextSoft)
                        )
                    }
                }
            }
        ) { insets ->
            Box(Modifier.fillMaxSize().padding(insets).background(Brush.verticalGradient(listOf(Color(0xFF091724), Ink)))) {
                if (privacyOpen) {
                    PrivacyScreen(onBack = { privacyOpen = false }, onClear = {
                        LocalVault.clear(context); LocalThreatDatabase.clear(context); SafeBrowsingClient.clear(context); events.clear(); privacyOpen = false
                    })
                } else when (screen) {
                    Destination.Home -> HomeScreen(
                        events = events,
                        scanMessages = scanMessages && notificationAccess,
                        callRole = callRole,
                        scanNotificationLinks = scanNotificationLinks && notificationAccess,
                        googleLinkCheck = googleLinkCheck,
                        checkingLinks = checkingLinks,
                        onOpenEvents = { screen = Destination.Events },
                        onOpenProtection = { screen = Destination.Protection },
                        sampleText = sampleText,
                        onSampleTextChange = { sampleText = it; sampleResult = null },
                        sampleResult = sampleResult,
                        fileAssessment = fileAssessment,
                        scanningFile = scanningFile,
                        virusTotalBusy = virusTotalBusy,
                        onUploadToVirusTotal = { pendingUpload = true },
                        onPickFile = { filePicker.launch(arrayOf("*/*")) },
                        onMarkSpam = { id -> LocalVault.markSpam(context, id); refresh() },
                        onAnalyze = {
                            if (sampleText.isNotBlank()) {
                                val assessment = LocalRiskAnalyzer.inspect(sampleText)
                                sampleResult = assessment
                                val urls = LocalRiskAnalyzer.extractLinks(sampleText)
                                val event = ScanEvent(kind = if (urls.isNotEmpty()) "link" else "message", source = "Ручная проверка",
                                    title = assessment.title, content = sampleText.take(1500), level = assessment.level)
                                if (urls.isNotEmpty() && googleLinkCheck) coroutineScope.launch {
                                    checkingLinks = true
                                    val checked = withContext(Dispatchers.IO) { SafeBrowsingClient.checkUrls(context, urls) }
                                    val linkResults = urls.map { url ->
                                        val verdict = checked[url] ?: SafeBrowsingVerdict("unavailable", message = "Для этого адреса результат не получен.")
                                        url to LocalRiskAnalyzer.applySafeBrowsing(LocalRiskAnalyzer.inspectUrl(url), verdict)
                                    }
                                    val severity = listOf("high", "medium", "low", "unknown").first { level ->
                                        (assessment.level == level) || linkResults.any { it.second.level == level }
                                    }
                                    val title = when {
                                        linkResults.any { it.second.onlineStatus == "Найдена в базе угроз" } -> "Google обнаружил опасную ссылку"
                                        severity == "high" -> assessment.title
                                        severity == "medium" -> assessment.title
                                        linkResults.all { it.second.level == "low" } -> "В проверенной базе угроз совпадений нет"
                                        linkResults.any { it.second.onlineStatus == "Онлайн-проверка недоступна" } -> "Не все ссылки удалось проверить"
                                        else -> linkResults.firstOrNull()?.second?.title ?: assessment.title
                                    }
                                    val finalAssessment = assessment.copy(level = severity, title = title,
                                        destination = linkResults.firstOrNull()?.second?.destination,
                                        onlineStatus = when {
                                            linkResults.any { it.second.onlineStatus == "Найдена в базе угроз" } -> "Google Safe Browsing нашёл угрозу"
                                            linkResults.all { it.second.onlineStatus == "Совпадений в базе не найдено" } -> "Все адреса сверены: совпадений нет"
                                            linkResults.any { it.second.onlineStatus == "Онлайн-проверка недоступна" } -> "Часть адресов не удалось сверить"
                                            else -> "Онлайн-проверка завершена"
                                        },
                                        reasons = (assessment.reasons + linkResults.flatMap { (url, item) ->
                                            listOf("Сайт по ссылке: ${item.destination ?: "не удалось определить"} ($url)") + item.reasons
                                        }).distinct())
                                    sampleResult = finalAssessment
                                    LocalVault.add(context, event.copy(title = finalAssessment.title,
                                        content = (finalAssessment.reasons.joinToString("\n") + "\nСтатус: ${finalAssessment.onlineStatus}").take(1500), level = finalAssessment.level))
                                    checkingLinks = false
                                    refresh()
                                } else {
                                    if (urls.isNotEmpty()) {
                                        val destinations = urls.map { url ->
                                            val local = LocalRiskAnalyzer.inspectUrl(url)
                                            "Сайт по ссылке: ${local.destination ?: "не удалось определить"}. Онлайн-проверка Google Safe Browsing выключена."
                                        }
                                        sampleResult = assessment.copy(destination = urls.firstOrNull()?.let { LocalRiskAnalyzer.inspectUrl(it).destination },
                                            reasons = (assessment.reasons + destinations).distinct())
                                    }
                                    LocalVault.add(context, event.copy(content = if (urls.isEmpty()) sampleText.take(1500) else
                                        (sampleResult!!.reasons.joinToString("\n") + "\n" + urls.joinToString("\n")).take(1500)))
                                    refresh()
                                }
                            }
                        }
                    )
                    Destination.Events -> EventsScreen(events, onMarkSpam = { id -> LocalVault.markSpam(context, id); refresh() })
                    Destination.Protection -> ProtectionScreen(
                        notificationAccess = notificationAccess,
                        scanMessages = scanMessages,
                        scanNotificationLinks = scanNotificationLinks,
                        googleLinkCheck = googleLinkCheck,
                        scanDownloads = scanDownloads,
                        virusTotalEnabled = virusTotalEnabled,
                        contactPermission = contactPermission,
                        callRole = callRole,
                        autoBlock = autoBlock,
                        notificationPermission = notificationPermission,
                        onToggleMessages = { enabled ->
                            context.getSharedPreferences("settings", 0).edit().putBoolean("scan_messages", enabled).apply(); refresh()
                            if (enabled && !notificationAccess) openNotificationListenerSettings(context)
                        },
                        onToggleNotificationLinks = { enabled ->
                            context.getSharedPreferences("settings", 0).edit().putBoolean("scan_notification_links", enabled).apply(); refresh()
                            if (enabled && !notificationAccess) openNotificationListenerSettings(context)
                        },
                        onToggleGoogleLinkCheck = { enabled ->
                            context.getSharedPreferences("settings", 0).edit().putBoolean("google_link_check", enabled).apply()
                            googleLinkCheck = enabled
                        },
                        onToggleDownloads = { enabled ->
                            context.getSharedPreferences("settings", 0).edit().putBoolean("scan_downloads", enabled).apply(); refresh()
                        },
                        onToggleVirusTotal = { enabled ->
                            context.getSharedPreferences("settings", 0).edit().putBoolean("virustotal_enabled", enabled).apply()
                            virusTotalEnabled = enabled
                            if (enabled && fileAssessment?.sha256 != null) coroutineScope.launch {
                                virusTotalBusy = true
                                val current = fileAssessment!!
                                val vt = withContext(Dispatchers.IO) { VirusTotalClient.lookup(current.sha256!!) }
                                if (vt.status == "found" && vt.detections > 0) LocalThreatDatabase.rememberPositive(context, current.sha256!!, vt)
                                fileAssessment = if (vt.status == "found" && vt.detections > 0) current.copy(virusTotal = vt, level = "high", title = "VirusTotal обнаружил совпадения") else current.copy(virusTotal = vt)
                                virusTotalBusy = false
                            }
                        },
                        onRequestContacts = { contactsPermissionLauncher.launch(Manifest.permission.READ_CONTACTS) },
                        onCallRole = {
                            if (Build.VERSION.SDK_INT >= 29) {
                                val manager = context.getSystemService(RoleManager::class.java)
                                roleLauncher.launch(manager.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING))
                            }
                        },
                        onToggleAutoBlock = { enabled -> context.getSharedPreferences("settings", 0).edit().putBoolean("auto_block", enabled).apply(); refresh() },
                        onNotificationPermission = {
                            if (Build.VERSION.SDK_INT >= 33) notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        },
                        onPrivacy = { privacyOpen = true }
                    )
                }
            }
        }
        if (pendingUpload) AlertDialog(
            onDismissRequest = { pendingUpload = false },
            title = { Text("Отправить файл в VirusTotal?") },
            text = { Text("Будет отправлено всё содержимое файла через сервер ScamGuard в VirusTotal (до 20 МБ). Переданные образцы могут стать доступными партнёрам VirusTotal. Не отправляйте личные, рабочие или конфиденциальные файлы.", color = TextSoft) },
            confirmButton = { TextButton(onClick = {
                pendingUpload = false
                val uri = scannedUri
                val assessment = fileAssessment
                if (uri != null && assessment != null) coroutineScope.launch {
                    virusTotalBusy = true
                    val vt = withContext(Dispatchers.IO) { VirusTotalClient.uploadAndWait(context, uri, assessment.name, assessment.size) }
                    if (assessment.sha256 != null && vt.status == "found" && vt.detections > 0) LocalThreatDatabase.rememberPositive(context, assessment.sha256, vt)
                    fileAssessment = if (vt.status == "found" && vt.detections > 0) assessment.copy(virusTotal = vt, level = "high", title = "VirusTotal обнаружил совпадения") else assessment.copy(virusTotal = vt)
                    virusTotalBusy = false
                }
            }) { Text("Согласен, отправить", color = Red) } },
            dismissButton = { TextButton(onClick = { pendingUpload = false }) { Text("Отмена", color = TextSoft) } }
        )
    }
}

@Composable
private fun Page(modifier: Modifier = Modifier, content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) {
    LazyColumn(modifier.fillMaxSize(), contentPadding = androidx.compose.foundation.layout.PaddingValues(start = 20.dp, end = 20.dp, top = 14.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item { Column(content = content) }
    }
}

@Composable
private fun HomeScreen(
    events: List<ScanEvent>, scanMessages: Boolean, callRole: Boolean, scanNotificationLinks: Boolean,
    googleLinkCheck: Boolean, checkingLinks: Boolean,
    onOpenEvents: () -> Unit, onOpenProtection: () -> Unit,
    sampleText: String, onSampleTextChange: (String) -> Unit,
    sampleResult: RiskAssessment?, fileAssessment: FileAssessment?, scanningFile: Boolean, virusTotalBusy: Boolean,
    onUploadToVirusTotal: () -> Unit, onPickFile: () -> Unit,
    onMarkSpam: (String) -> Unit, onAnalyze: () -> Unit
) {
    val context = LocalContext.current
    var urlToConfirm by remember { mutableStateOf<String?>(null) }
    Page {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(42.dp).clip(RoundedCornerShape(14.dp)).background(TealDark), contentAlignment = Alignment.Center) {
                    Icon(Icons.Outlined.Shield, null, tint = Teal, modifier = Modifier.size(25.dp))
                }
                Spacer(Modifier.width(10.dp))
                Column {
                    Text("ScamGuard", color = TextMain, fontSize = 19.sp, fontWeight = FontWeight.ExtraBold)
                    Text("ЗАЩИТА НА УСТРОЙСТВЕ", color = Teal, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                }
            }
            StatusChip(if (scanMessages || scanNotificationLinks || callRole) "ЗАЩИТА АКТИВНА" else "НАСТРОЙКА")
        }

        Card(shape = RoundedCornerShape(24.dp), colors = CardDefaults.cardColors(containerColor = Panel)) {
            Row(Modifier.fillMaxWidth().background(Brush.horizontalGradient(listOf(Color(0xFF102B36), Panel))).padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Сначала проверь.", color = TextMain, fontSize = 24.sp, fontWeight = FontWeight.ExtraBold, lineHeight = 29.sp)
                    Text("Потом решай.", color = Teal, fontSize = 24.sp, fontWeight = FontWeight.ExtraBold, lineHeight = 29.sp)
                    Spacer(Modifier.height(10.dp))
                    Text("Ссылки, уведомления и файлы анализируются на телефоне.", color = TextSoft, fontSize = 13.sp, lineHeight = 19.sp)
                }
                Box(Modifier.size(75.dp).clip(CircleShape).background(TealDark.copy(alpha = .68f)), contentAlignment = Alignment.Center) {
                    Icon(Icons.Outlined.Shield, null, tint = Teal, modifier = Modifier.size(48.dp))
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricCard(Modifier.weight(1f), Icons.Outlined.MarkEmailUnread, "Ссылки", if (scanNotificationLinks) "В уведомлениях" else "По запросу", scanNotificationLinks)
            MetricCard(Modifier.weight(1f), Icons.Outlined.PhoneInTalk, "Звонки", if (callRole) "Определение" else "Не настроены", callRole)
        }

        Card(shape = RoundedCornerShape(18.dp), colors = CardDefaults.cardColors(containerColor = Panel)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Lock, null, tint = Teal, modifier = Modifier.size(19.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Данные остаются на телефоне", color = TextMain, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                }
                Text("История хранится в зашифрованном файле. Онлайн-проверка ссылок и хешей файлов выключена, пока ты отдельно не включишь её в разделе «Защита».", color = TextSoft, fontSize = 12.sp, lineHeight = 18.sp)
                Text("Подключить защиту", color = Teal, fontSize = 13.sp, fontWeight = FontWeight.Bold, modifier = Modifier.clickable(onClick = onOpenProtection))
            }
        }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Быстрая проверка", color = TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            Text(if (googleLinkCheck) "Google Safe Browsing" else "Локально", color = Teal, fontSize = 11.sp)
        }
        Card(shape = RoundedCornerShape(18.dp), colors = CardDefaults.cardColors(containerColor = Panel)) {
            Column(Modifier.padding(15.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
                BasicTextField(value = sampleText, onValueChange = onSampleTextChange, modifier = Modifier.fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp)).background(Ink).border(1.dp, Border, RoundedCornerShape(12.dp)).padding(14.dp),
                    textStyle = androidx.compose.ui.text.TextStyle(color = TextMain, fontSize = 14.sp), cursorBrush = SolidColor(Teal),
                    decorationBox = { inner -> Box { if (sampleText.isEmpty()) Text("Вставьте текст сообщения или ссылку", color = TextSoft, fontSize = 13.sp); inner() } })
                Button(onClick = onAnalyze, enabled = sampleText.isNotBlank() && !checkingLinks, colors = ButtonDefaults.buttonColors(containerColor = Teal, contentColor = Ink), shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
                    Text(if (checkingLinks) "Сверяю с базой угроз…" else "Проверить текст", fontWeight = FontWeight.Bold)
                }
                sampleResult?.let { result ->
                    AssessmentLine(result)
                    LocalRiskAnalyzer.extractLinks(sampleText).firstOrNull()?.let { foundUrl ->
                        OutlinedButton(onClick = { urlToConfirm = foundUrl }, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp)) {
                            Text("Перейти к ссылке после проверки", color = TextMain, fontWeight = FontWeight.Bold)
                        }
                    }
                }
                OutlinedButton(onClick = onPickFile, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp)) {
                    Icon(Icons.Outlined.InsertDriveFile, null, tint = Teal)
                    Spacer(Modifier.width(8.dp))
                    Text("Проверить скачанный файл", color = TextMain, fontWeight = FontWeight.Bold)
                }
                Text("Можно также выбрать ScamGuard в меню «Поделиться» или «Открыть с помощью» у скачанного файла.", color = TextSoft, fontSize = 11.sp, lineHeight = 16.sp)
                if (scanningFile) Text("Проверяю файл локально…", color = Teal, fontSize = 12.sp)
                fileAssessment?.let { FileAssessmentCard(it, virusTotalBusy, onUploadToVirusTotal) }
            }
        }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Последние события", color = TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            Text("Все", color = Teal, fontSize = 13.sp, modifier = Modifier.clickable(onClick = onOpenEvents))
        }
        if (events.isEmpty()) EmptyState("Здесь появятся проверенные уведомления и звонки.")
        else events.take(3).forEach { event -> EventCard(event, onMarkSpam = { onMarkSpam(event.id) }) }
        Spacer(Modifier.height(8.dp))
    }
    urlToConfirm?.let { rawUrl ->
        val url = if (rawUrl.startsWith("www.", true)) "https://$rawUrl" else rawUrl
        AlertDialog(
            onDismissRequest = { urlToConfirm = null },
            title = { Text("Перед переходом проверьте адрес") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(url, color = TextMain)
                    Text(sampleResult?.reasons?.joinToString("\n") ?: "Локальная проверка не подтвердила безопасность этого адреса.", color = TextSoft)
                    Text("Сайт откроется только после вашего нажатия. ScamGuard не может гарантировать безопасность страницы.", color = TextSoft)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    urlToConfirm = null
                    runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
                }) { Text("Открыть в браузере", color = Teal) }
            },
            dismissButton = { TextButton(onClick = { urlToConfirm = null }) { Text("Отмена", color = TextSoft) } }
        )
    }
}

@Composable
private fun EventsScreen(events: List<ScanEvent>, onMarkSpam: (String) -> Unit) {
    Page {
        ScreenTitle("История проверок", "События хранятся только на этом устройстве.")
        if (events.isEmpty()) EmptyState("Пока нет событий. Включите проверку уведомлений или звонков в разделе «Защита».")
        else events.forEach { event -> EventCard(event, onMarkSpam = { onMarkSpam(event.id) }) }
    }
}

@Composable
private fun ProtectionScreen(
    notificationAccess: Boolean, scanMessages: Boolean, scanNotificationLinks: Boolean, callRole: Boolean, autoBlock: Boolean,
    googleLinkCheck: Boolean,
    scanDownloads: Boolean, virusTotalEnabled: Boolean, contactPermission: Boolean,
    notificationPermission: Boolean,
    onToggleMessages: (Boolean) -> Unit, onToggleNotificationLinks: (Boolean) -> Unit, onToggleGoogleLinkCheck: (Boolean) -> Unit,
    onToggleDownloads: (Boolean) -> Unit,
    onToggleVirusTotal: (Boolean) -> Unit,
    onRequestContacts: () -> Unit,
    onCallRole: () -> Unit, onToggleAutoBlock: (Boolean) -> Unit,
    onNotificationPermission: () -> Unit, onPrivacy: () -> Unit
) {
    val context = LocalContext.current
    var overlayResults by remember { mutableStateOf<List<OverlayApp>?>(null) }
    Page {
        ScreenTitle("Настройка защиты", "Разрешения можно отозвать в настройках Android.")

        FeatureCard(Icons.Outlined.NotificationsActive, "Сообщения из уведомлений", "ScamGuard проверяет уведомления категории «сообщения». Текст и история остаются в зашифрованном локальном хранилище.", notificationAccess && scanMessages) {
            ToggleRow("Проверять сообщения", scanMessages, onToggleMessages)
            if (!notificationAccess) Text("Android может блокировать это разрешение для APK, установленной вручную. Если появилось «Настройки с ограниченным доступом», откройте Android: Приложения → ScamGuard → ⋮ → Разрешить ограниченные настройки, затем вернитесь и включите доступ. Это разрешение позволяет ScamGuard читать уведомления на устройстве.", color = TextSoft, fontSize = 11.sp, lineHeight = 16.sp)
        }

        FeatureCard(Icons.Outlined.Security, "Ссылки в уведомлениях", "По желанию проверяет адреса в уведомлениях приложений и показывает предупреждение. Функция получает текст уведомлений, но сохраняет только подозрительные ссылки. Если отдельно включена проверка сообщений, их история сохраняется в шифрованном виде. Обработка выполняется на телефоне.", notificationAccess && scanNotificationLinks) {
            ToggleRow("Искать подозрительные ссылки", scanNotificationLinks, onToggleNotificationLinks)
            if (!notificationAccess) Text("Сначала разрешите ограниченные настройки в карточке приложения Android, если система блокирует доступ.", color = TextSoft, fontSize = 11.sp)
        }

        FeatureCard(Icons.Outlined.Security, "Проверка ссылок по Google", "Отправляет только найденные URL, не текст сообщения, в Google Safe Browsing. Результат показывает совпадения с известной базой угроз и домен ссылки. Короткие и перенаправляющие ссылки могут скрывать конечную страницу; отсутствие совпадения не гарантирует безопасность.", googleLinkCheck) {
            ToggleRow("Включить онлайн-проверку ссылок", googleLinkCheck, onToggleGoogleLinkCheck)
            if (googleLinkCheck) Text("Не включай проверку для ссылок с персональными токенами или приватными параметрами: полный URL будет передан Google.", color = Amber, fontSize = 11.sp, lineHeight = 15.sp)
        }

        FeatureCard(Icons.Outlined.InsertDriveFile, "Автопроверка загрузок", "Проверяет APK и другие исполняемые файлы, о завершении которых сообщает системный загрузчик Android. Не все браузеры используют его; проверка не блокирует установку и не заменяет антивирус.", scanDownloads) {
            ToggleRow("Проверять APK после загрузки", scanDownloads, onToggleDownloads)
        }

        FeatureCard(Icons.Outlined.Security, "База VirusTotal", "Выключено по умолчанию. При включении отправляется только SHA-256, без самого файла. Если хеша нет в базе, можно отдельно согласиться на передачу файла до 20 МБ. VirusTotal может делиться образцами с партнёрами.", virusTotalEnabled) {
            ToggleRow("Искать хеш в VirusTotal", virusTotalEnabled, onToggleVirusTotal)
        }

        FeatureCard(Icons.Outlined.WarningAmber, "Поиск приложений с рекламными окнами", "Показывает обычные приложения, которым Android разрешил отображаться поверх других окон. Это только список для проверки: разрешение само по себе не означает, что приложение показывает рекламу.", overlayResults?.isNotEmpty() == true) {
            ActionButton("Проверить разрешения приложений") { overlayResults = OverlayAppScanner.findAllowedOverlayApps(context) }
            overlayResults?.let { apps ->
                if (apps.isEmpty()) {
                    Text("Среди найденных приложений с иконкой запуска разрешение на всплывающие окна не обнаружено.", color = TextSoft, fontSize = 11.sp)
                } else {
                    Text("Разрешение включено у ${apps.size} приложений:", color = TextSoft, fontSize = 11.sp)
                    apps.take(10).forEach { app ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(app.label, color = TextMain, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(app.packageName, color = TextSoft, fontSize = 9.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Spacer(Modifier.width(8.dp))
                            OutlinedButton(onClick = {
                                val permissionSettings = Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:${app.packageName}"))
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                runCatching { context.startActivity(permissionSettings) }.onFailure {
                                    context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${app.packageName}"))
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                                }
                            }) { Text("Проверить", fontSize = 10.sp, color = Teal) }
                        }
                    }
                    if (apps.size > 10) Text("Показаны первые 10. Остальные приложения можно проверить в настройках Android.", color = TextSoft, fontSize = 10.sp)
                }
            }
        }

        FeatureCard(Icons.Outlined.Call, "Входящие звонки", "Android передаёт номер неизвестного звонящего. Приложение не слушает разговор и не видит аудио.", callRole) {
            if (!callRole) ActionButton("Включить определение звонков", onCallRole)
            else {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.CheckCircle, null, tint = Teal, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp)); Text("Роль включена", color = Teal, fontSize = 13.sp)
                }
                ToggleRow("Блокировать только номера, отмеченные мной как спам", autoBlock, onToggleAutoBlock)
            }
        }

        FeatureCard(Icons.Outlined.PhoneInTalk, "Имена из контактов", "По желанию сверяет номер звонящего с телефонной книгой на этом устройстве. Имена и список контактов не отправляются в сеть. Разрешение можно отозвать в настройках Android.", contactPermission) {
            if (!contactPermission) ActionButton("Разрешить сверку с контактами", onRequestContacts)
            else Text("Сверка выполняется на телефоне при обработке звонка.", color = Teal, fontSize = 11.sp)
        }

        FeatureCard(Icons.Outlined.NotificationsActive, "Предупреждения ScamGuard", "Нужны, чтобы показать найденную подозрительную ссылку или предупреждение о звонке.", notificationPermission) {
            if (!notificationPermission) ActionButton("Разрешить уведомления", onNotificationPermission)
            else Text("Разрешение включено", color = Teal, fontSize = 13.sp)
        }

        Card(shape = RoundedCornerShape(18.dp), colors = CardDefaults.cardColors(containerColor = Panel)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Важно о SMS и звонках", color = TextMain, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Bullet("Читаются только уведомления-сообщения, не вся история SMS.")
                Bullet("Звонки проверяются через системную роль Android; доступ к журналу звонков не запрашивается.")
                Bullet("Новые номера сами по себе не считаются мошенническими. Автоблокировка действует только для номеров, которые вы отметили как спам.")
                Bullet("Проверка выполняется локальными правилами. Это подсказка, а не доказательство мошенничества.")
                Bullet("APK из загрузок проверяется автоматически только если системный загрузчик Android передал ScamGuard событие и доступ к файлу. Для браузеров, которые хранят загрузки отдельно, используйте выбор или отправку файла.")
                Bullet("Найденные приложения с разрешением всплывающих окон не обязательно вредоносны. ScamGuard не закрывает рекламу автоматически и не удаляет приложения.")
            }
        }

        OutlinedButton(onClick = onPrivacy, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(13.dp)) {
            Icon(Icons.Outlined.PrivacyTip, null, tint = Teal); Spacer(Modifier.width(8.dp)); Text("Приватность и удаление данных", color = TextMain)
        }
    }
}

@Composable
private fun PrivacyScreen(onBack: () -> Unit, onClear: () -> Unit) {
    Page {
        ScreenTitle("Локальная приватность", "Сообщения и номера остаются на телефоне. Проверка ссылок отправляет URL в Google только по отдельному переключателю.")
        FeatureCard(Icons.Outlined.Lock, "Шифрование на устройстве", "История событий хранится в приложении и шифруется ключом Android Keystore. Резервное копирование приложения отключено.", true) { }
        FeatureCard(Icons.Outlined.Security, "Онлайн-проверки по выбору", "Google Safe Browsing получает только URL и только при включённой онлайн-проверке ссылок. VirusTotal получает SHA-256 только при отдельном переключателе; файл передаётся только после подтверждения.", true) { }
        FeatureCard(Icons.Outlined.PhoneInTalk, "Доступ к контактам по желанию", "Без разрешения контактов имя звонящего не показывается. При разрешении ScamGuard ищет только совпадающий номер на устройстве.", true) { }
        FeatureCard(Icons.Outlined.DeleteOutline, "Очистить локальные данные", "Удалит сохранённые события и локальный кэш распознанных хешей VirusTotal.", false) {
            Button(onClick = onClear, colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF45232B), contentColor = Red), shape = RoundedCornerShape(12.dp)) {
                Icon(Icons.Outlined.DeleteOutline, null); Spacer(Modifier.width(8.dp)); Text("Удалить историю")
            }
        }
        OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(13.dp)) { Text("Назад", color = TextMain) }
    }
}

@Composable
private fun FeatureCard(icon: androidx.compose.ui.graphics.vector.ImageVector, title: String, description: String, active: Boolean, controls: @Composable () -> Unit) {
    Card(shape = RoundedCornerShape(18.dp), colors = CardDefaults.cardColors(containerColor = Panel), border = androidx.compose.foundation.BorderStroke(1.dp, Border)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(38.dp).clip(RoundedCornerShape(12.dp)).background(if (active) TealDark else PanelRaised), contentAlignment = Alignment.Center) {
                    Icon(icon, null, tint = if (active) Teal else TextSoft, modifier = Modifier.size(21.dp))
                }
                Spacer(Modifier.width(11.dp))
                Column(Modifier.weight(1f)) {
                    Text(title, color = TextMain, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    Text(if (active) "Включено" else "Не включено", color = if (active) Teal else TextSoft, fontSize = 11.sp)
                }
                if (active) Icon(Icons.Outlined.CheckCircle, null, tint = Teal, modifier = Modifier.size(20.dp))
            }
            Text(description, color = TextSoft, fontSize = 12.sp, lineHeight = 18.sp)
            controls()
        }
    }
}

@Composable
private fun EventCard(event: ScanEvent, onMarkSpam: () -> Unit) {
    val accent = when (event.level) { "high" -> Red; "medium", "unknown" -> Amber; else -> Teal }
    Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = Panel), border = androidx.compose.foundation.BorderStroke(1.dp, Border)) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(30.dp).clip(CircleShape).background(accent.copy(alpha = .15f)), contentAlignment = Alignment.Center) {
                    Icon(when (event.kind) {
                        "call" -> Icons.Outlined.Call
                        "file" -> Icons.Outlined.InsertDriveFile
                        "link" -> Icons.Outlined.Security
                        else -> Icons.Outlined.Sms
                    }, null, tint = accent, modifier = Modifier.size(17.dp))
                }
                Spacer(Modifier.width(9.dp))
                Column(Modifier.weight(1f)) {
                    Text(event.title, color = TextMain, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    Text("${event.source} · ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(event.createdAt))}", color = TextSoft, fontSize = 10.sp)
                }
                Text(when (event.level) { "high" -> "УГРОЗА"; "medium" -> "ПРОВЕРЬТЕ"; "low" -> "НЕТ СОВПАДЕНИЙ"; "contact" -> "КОНТАКТ"; else -> "НЕИЗВЕСТНО" }, color = accent, fontSize = 9.sp, fontWeight = FontWeight.Bold)
            }
            if (event.content.isNotBlank()) Text(event.content, color = TextSoft, fontSize = 12.sp, lineHeight = 17.sp, maxLines = 4, overflow = TextOverflow.Ellipsis)
            if (event.kind == "call" && event.verdict != "spam") {
                Text("Пометить этот номер как спам", color = Teal, fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.clickable(onClick = onMarkSpam))
            }
        }
    }
}

@Composable
private fun MetricCard(modifier: Modifier, icon: androidx.compose.ui.graphics.vector.ImageVector, title: String, status: String, active: Boolean) {
    Card(modifier, shape = RoundedCornerShape(17.dp), colors = CardDefaults.cardColors(containerColor = Panel), border = androidx.compose.foundation.BorderStroke(1.dp, Border)) {
        Column(Modifier.padding(13.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Icon(icon, null, tint = if (active) Teal else TextSoft, modifier = Modifier.size(20.dp))
            Text(title, color = TextSoft, fontSize = 10.sp)
            Text(status, color = if (active) Teal else TextMain, fontSize = 12.sp, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChecked: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = TextMain, fontSize = 12.sp, lineHeight = 17.sp, modifier = Modifier.weight(1f).padding(end = 10.dp))
        Switch(checked, onCheckedChange = onChecked, colors = SwitchDefaults.colors(checkedThumbColor = Ink, checkedTrackColor = Teal, uncheckedThumbColor = TextSoft, uncheckedTrackColor = PanelRaised))
    }
}

@Composable
private fun ActionButton(label: String, onClick: () -> Unit) {
    Button(onClick, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp), colors = ButtonDefaults.buttonColors(containerColor = Teal, contentColor = Ink)) {
        Text(label, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun AssessmentLine(assessment: RiskAssessment) {
    val accent = when (assessment.level) { "high" -> Red; "medium", "unknown" -> Amber; else -> Teal }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(accent.copy(alpha = .09f)).padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Text(assessment.title, color = accent, fontWeight = FontWeight.Bold, fontSize = 13.sp)
        assessment.destination?.let { Text("Сайт по адресу: $it", color = TextMain, fontSize = 11.sp, lineHeight = 16.sp) }
        assessment.onlineStatus?.let { Text("Google Safe Browsing: $it", color = if (assessment.level == "low") Teal else TextSoft, fontSize = 11.sp) }
        assessment.reasons.forEach { Text("• $it", color = TextSoft, fontSize = 11.sp, lineHeight = 16.sp) }
        Text("Предварительный анализ, не гарантия безопасности.", color = TextSoft, fontSize = 10.sp)
    }
}

@Composable
private fun FileAssessmentCard(assessment: FileAssessment, virusTotalBusy: Boolean, onUploadToVirusTotal: () -> Unit) {
    val accent = when (assessment.level) { "high" -> Red; "medium", "unknown" -> Amber; else -> Teal }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(accent.copy(alpha = .09f)).padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(assessment.title, color = accent, fontWeight = FontWeight.Bold, fontSize = 13.sp)
        Text(assessment.name, color = TextMain, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
        assessment.reasons.filterNot { assessment.virusTotal != null && it.startsWith("ScamGuard не подключён к антивирусной базе") }
            .forEach { Text("• $it", color = TextSoft, fontSize = 11.sp, lineHeight = 16.sp) }
        assessment.virusTotal?.let { vt ->
            val verdict = when {
                vt.status == "found" && vt.detections > 0 -> "VirusTotal: ${vt.detections} срабатываний"
                vt.status == "found" -> "VirusTotal: совпадений не найдено; это не гарантия безопасности."
                else -> "VirusTotal: ${vt.message.ifBlank { "результат неизвестен" }}"
            }
            Text(verdict, color = if (vt.status == "found" && vt.detections > 0) Red else TextSoft, fontSize = 11.sp, lineHeight = 16.sp)
        }
        if (!virusTotalBusy && assessment.virusTotal?.status == "not_found") {
            OutlinedButton(onClick = onUploadToVirusTotal, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(10.dp)) { Text("Отправить файл в VirusTotal…", color = TextMain) }
        }
        if (virusTotalBusy) Text("Проверка VirusTotal…", color = Teal, fontSize = 11.sp)
        Text("Это локальный анализ признаков, а не антивирусная проверка. Отсутствие найденных признаков не доказывает, что файл безопасен.", color = TextSoft, fontSize = 10.sp, lineHeight = 15.sp)
        assessment.sha256?.let { Text("SHA-256  $it", color = TextSoft, fontSize = 8.sp, lineHeight = 12.sp) }
    }
}

@Composable
private fun ScreenTitle(title: String, subtitle: String) {
    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Text(title, color = TextMain, fontSize = 23.sp, fontWeight = FontWeight.ExtraBold)
        Text(subtitle, color = TextSoft, fontSize = 12.sp, lineHeight = 17.sp)
    }
}

@Composable
private fun StatusChip(label: String) {
    Row(Modifier.clip(CircleShape).background(TealDark.copy(alpha = .75f)).padding(horizontal = 10.dp, vertical = 7.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(6.dp).clip(CircleShape).background(Teal)); Spacer(Modifier.width(6.dp))
        Text(label, color = Teal, fontSize = 8.sp, fontWeight = FontWeight.Bold, letterSpacing = .5.sp)
    }
}

@Composable
private fun Bullet(text: String) {
    Row(verticalAlignment = Alignment.Top) {
        Text("•", color = Teal, fontSize = 14.sp); Spacer(Modifier.width(8.dp))
        Text(text, color = TextSoft, fontSize = 12.sp, lineHeight = 18.sp)
    }
}

@Composable
private fun EmptyState(text: String) {
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Panel).padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(Icons.Outlined.Security, null, tint = Teal, modifier = Modifier.size(31.dp))
        Text(text, color = TextSoft, fontSize = 12.sp, lineHeight = 18.sp)
    }
}
