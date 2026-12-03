const $ = (selector) => document.querySelector(selector);
const tabs = [...document.querySelectorAll(".tab")];
const panels = { link: $("#panel-link"), file: $("#panel-file") };

tabs.forEach((tab) => tab.addEventListener("click", () => {
  const selected = tab.dataset.tab;
  tabs.forEach((item) => {
    const active = item === tab;
    item.classList.toggle("active", active);
    item.setAttribute("aria-selected", String(active));
    item.tabIndex = active ? 0 : -1;
  });
  Object.entries(panels).forEach(([name, panel]) => { panel.hidden = name !== selected; });
}));

tabs.forEach((tab, index) => tab.addEventListener("keydown", (event) => {
  let nextIndex;
  if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
  else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
  else if (event.key === "Home") nextIndex = 0;
  else if (event.key === "End") nextIndex = tabs.length - 1;
  else return;
  event.preventDefault();
  tabs[nextIndex].focus();
  tabs[nextIndex].click();
}));

function renderResult(element, kind, title, details, meta = "", action = null) {
  element.className = `result ${kind}`;
  element.replaceChildren();
  const heading = document.createElement("div");
  heading.className = "result-heading";
  const badge = document.createElement("span");
  badge.className = "result-badge";
  const badgeIcon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  badgeIcon.setAttribute("viewBox", "0 0 24 24");
  badgeIcon.setAttribute("aria-hidden", "true");
  const badgePath = document.createElementNS("http://www.w3.org/2000/svg", "path");
  badgePath.setAttribute("d", kind === "safe"
    ? "m5 12 4 4L19 6"
    : kind === "danger"
      ? "M12 8v5m0 4h.01"
      : kind === "warn"
        ? "M12 3 22 21H2L12 3Zm0 6v5m0 3h.01"
        : "M12 11v5m0-9h.01");
  badgePath.setAttribute("stroke-linecap", "round");
  badgePath.setAttribute("stroke-linejoin", "round");
  badgeIcon.append(badgePath);
  badge.append(badgeIcon);
  const label = document.createElement("span");
  label.textContent = title;
  heading.append(badge, label);
  const body = document.createElement("div");
  body.className = "result-details";
  if (Array.isArray(details)) {
    const list = document.createElement("ul");
    details.forEach((detail) => { const item = document.createElement("li"); item.textContent = detail; list.append(item); });
    body.append(list);
  } else body.textContent = details;
  element.append(heading, body);
  if (meta) {
    const metadata = document.createElement("div");
    metadata.className = "result-meta";
    metadata.textContent = meta;
    element.append(metadata);
  }
  if (action?.href && action?.label) {
    const reportLink = document.createElement("a");
    reportLink.className = "result-action";
    reportLink.href = action.href;
    reportLink.target = "_blank";
    reportLink.rel = "noopener noreferrer";
    reportLink.referrerPolicy = "no-referrer";
    reportLink.textContent = action.label + " ↗";
    element.append(reportLink);
  }
  element.hidden = false;
}

const shorteners = new Set(["bit.ly", "t.co", "tinyurl.com", "is.gd", "cutt.ly", "rb.gy", "rebrand.ly", "tiny.cc", "ow.ly"]);
const suspiciousExtensions = /\.(?:exe|dll|scr|bat|cmd|com|ps1|vbs|js|jar|msi|hta|lnk|iso)$/i;
const knownRiskyTlds = new Set(["zip", "mov", "click", "top", "xyz", "work", "country"]);

function hasInvalidDnsHostname(host) {
  if (!host) return true;
  if (host.startsWith("[") && host.endsWith("]")) return false;
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return false;
  const labels = host.replace(/\.$/, "").split(".");
  return labels.some((label) => label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
}

function assessUrl(raw) {
  const input = raw.trim();
  if (!input) return { error: "Введите ссылку, которую хотите проверить." };
  if (/^(?:javascript|data|file|vbscript):/i.test(input)) return { level: "danger", title: "Опасная схема ссылки", reasons: ["Ссылка использует схему, которая может выполнять код или обращаться к локальным данным.", "Не открывайте её."] };
  let url;
  try { url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(input) ? input : `https://${input}`); }
  catch { return { error: "Не удалось распознать адрес. Проверьте, что ссылка введена полностью." }; }
  if (!/^https?:$/.test(url.protocol)) return { level: "danger", title: "Неподдерживаемый протокол", reasons: [`Протокол ${url.protocol} не является обычной веб-ссылкой.`] };
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  const reasons = [];
  const pathAndQuery = `${url.pathname}${url.search}`;
  const invalidHost = hasInvalidDnsHostname(host);
  if (invalidHost) reasons.push("В доменном имени есть символы или части, не соответствующие обычному формату интернет-доменов. Такой адрес может быть подделан или введён с ошибкой.");
  if (url.username || url.password) reasons.push("В адрес встроены данные для входа — это часто используют для маскировки настоящего сайта.");
  if (host.startsWith("xn--") || host.split(".").some((part) => part.startsWith("xn--"))) reasons.push("В домене есть международные символы в кодировке Punycode; проверьте его особенно внимательно.");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(":")) reasons.push("Вместо обычного доменного имени используется IP-адрес.");
  if (shorteners.has(host)) reasons.push("Ссылка сокращена — конечный адрес скрыт.");
  if (host.split(".").length > 5) reasons.push("У адреса необычно много поддоменов.");
  if (knownRiskyTlds.has(host.split(".").at(-1))) reasons.push("Доменная зона иногда встречается у одноразовых или маскирующих сайтов; сама по себе она не доказывает мошенничество.");
  if (suspiciousExtensions.test(url.pathname)) reasons.push("Ссылка ведёт на исполняемый файл, который может запускать программы на устройстве.");
  if (/%[0-9a-f]{2}/i.test(pathAndQuery) && /%40|%2f|%5c/i.test(pathAndQuery)) reasons.push("В пути есть закодированные символы, которыми иногда скрывают назначение адреса.");
  if (url.protocol === "http:") reasons.push("Соединение не защищено HTTPS.");
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  const highRisk = invalidHost || url.username || url.password || isIp || suspiciousExtensions.test(url.pathname);
  const level = highRisk ? "danger" : reasons.length ? "warn" : "unknown";
  const title = level === "danger" ? (invalidHost ? "Домен некорректен — не открывайте ссылку" : "Обнаружены опасные признаки") : level === "warn" ? "Ссылка выглядит подозрительно" : "Безопасность не подтверждена";
  if (level === "unknown") reasons.push("Локальная проверка не обнаружила очевидных подозрительных признаков.");
  else reasons.push("Это предварительный анализ признаков; без актуальной базы угроз нельзя подтвердить, что сайт вредоносный или безопасный.");
  return { level, title, reasons, meta: `Домен: ${host}`, onlineEligible: !invalidHost };
}

$("#link-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const result = assessUrl($("#url-input").value);
  const output = $("#link-result");
  if (result.error) return renderResult(output, "warn", "Нужна ссылка", result.error);
  if (!result.onlineEligible) {
    return renderResult(output, result.level, result.title, result.reasons, result.meta);
  }

  const button = $("#link-form .scan-button");
  button.disabled = true;
  button.firstChild.textContent = "Проверяем… ";
  try {
    if (location.hostname.endsWith(".github.io")) {
      renderResult(output, "unknown", "Для онлайн-проверки нужен сервер", [
        ...result.reasons,
        "Эта версия открыта на GitHub Pages. Он размещает только статические файлы и не запускает серверную функцию Google Safe Browsing.",
        "Чтобы включить проверку по базе угроз, разверните проект на Cloudflare Pages и добавьте GOOGLE_SAFE_BROWSING_API_KEY в Secrets. Пока адрес не проверен по онлайн-базе — не считайте его безопасным."
      ], result.meta);
      return;
    }

    const response = await fetch("/api/check-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: $("#url-input").value.trim() }),
      signal: AbortSignal.timeout(10000)
    });
    const report = await response.json();
    if (report.status === "threat") {
      const threatLabels = {
        MALWARE: "вредоносное ПО",
        SOCIAL_ENGINEERING: "фишинг или обманный сайт",
        UNWANTED_SOFTWARE: "нежелательное ПО",
        POTENTIALLY_HARMFUL_APPLICATION: "потенциально опасное приложение"
      };
      const threatNames = (report.threatTypes || []).map((type) => threatLabels[type] || type).join(", ") || "тип угрозы не уточнён";
      const details = [
        `База Google Safe Browsing отметила адрес: ${threatNames}.`,
        "Не открывайте ссылку и не вводите на ней личные данные."
      ];
      renderResult(output, "danger", "Найдена в базе угроз", details, result.meta);
    } else if (report.status === "no_match") {
      const details = [...result.reasons, "Google Safe Browsing выполнил проверку и не нашёл адрес в списках известных угроз. Это положительный результат. База может ещё не знать о новых угрозах."];
      const localRisk = result.level === "warn" || result.level === "danger";
      renderResult(output, localRisk ? result.level : "safe",
        localRisk ? "В базе угроз совпадений нет, но остались локальные признаки" : "Совпадений с известными угрозами нет",
        details, result.meta);
    } else {
      const explanations = {
        api_not_configured: "Google Safe Browsing пока не настроен. Добавьте GOOGLE_SAFE_BROWSING_API_KEY как Secret в Cloudflare Pages и перезапустите публикацию.",
        api_key_invalid: "Google сообщает, что API-ключ недействителен. Проверьте, что в Cloudflare Secret вставлен полный ключ из нужного проекта Google Cloud — не отправляйте его в чат.",
        api_key_restricted: "Google блокирует ключ из-за его ограничений. Для Cloudflare Workers оставьте ограничения приложения выключенными и разрешите Safe Browsing API в ограничениях API.",
        api_not_enabled: "В проекте Google Cloud не включён Safe Browsing API. Включите его в том же проекте, где создан этот ключ.",
        permission_denied: "Google отказал в доступе к Safe Browsing API для этого ключа или проекта. Проверьте настройки API и проекта Google Cloud.",
        request_rejected: `Google отклонил запрос (HTTP ${report.httpStatus || "?"}${report.googleStatus ? `, ${report.googleStatus}` : ""}${report.googleReason ? `, ${report.googleReason}` : ""})${report.googleMessage ? `: ${report.googleMessage}` : ""}. Проверьте настройки Safe Browsing API в Google Cloud; значение ключа сайт не показывает.`,
        quota_exceeded: "Исчерпан доступный лимит запросов Google Safe Browsing. Попробуйте позже и проверьте квоты проекта Google Cloud.",
        threat_service_unreachable: report.reason === "timeout"
          ? "Google Safe Browsing не ответил за 8 секунд. Результат неизвестен — повторите проверку позже."
          : "Cloudflare не смог соединиться с Google Safe Browsing. Результат неизвестен — не считайте ссылку безопасной.",
        invalid_upstream_response: "Google вернул неожиданный ответ. Результат неизвестен — не считайте ссылку безопасной.",
        request_too_large: "Запрос слишком большой. Уменьшите адрес и попробуйте снова."
      };
      const explanation = explanations[report.error] || "Не удалось получить ответ от базы угроз. Результат неизвестен — повторите позже и не считайте ссылку безопасной.";
      const kind = result.level === "danger" || result.level === "warn" ? result.level : "unknown";
      renderResult(output, kind, "Безопасность не подтверждена", [...result.reasons, explanation], result.meta);
    }
  } catch {
    const kind = result.level === "danger" || result.level === "warn" ? result.level : "unknown";
    renderResult(output, kind, "Онлайн-проверка недоступна", [...result.reasons, "Список угроз не ответил. Ссылка не считается проверенной или безопасной."], result.meta);
  } finally {
    button.disabled = false;
    button.innerHTML = 'Проверить ссылку <span>→</span>';
  }
});

$("#demo-link").addEventListener("click", () => {
  $("#url-input").value = "https://virus.com/po-seti/backrooms_escape_together";
  $("#link-result").hidden = true;
  $("#url-input").focus();
});

$("#google-test-link").addEventListener("click", () => {
  $("#url-input").value = "https://testsafebrowsing.appspot.com/s/phishing.html";
  $("#link-result").hidden = true;
  $("#url-input").focus();
});

const fileInput = $("#file-input");
const dropzone = $("#dropzone");
const filePicked = $("#file-picked");
const fileScan = $("#file-scan");
const maxFileSize = 25 * 1024 * 1024;
let selectedFile = null;

function humanSize(bytes) {
  if (bytes < 1024) return bytes + " Б";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " КБ";
  return (bytes / (1024 * 1024)).toFixed(1) + " МБ";
}

function selectFile(file) {
  selectedFile = file || null;
  $("#file-result").hidden = true;
  if (!file) {
    filePicked.hidden = true;
    fileScan.disabled = true;
    return;
  }
  filePicked.replaceChildren();
  const icon = document.createElement("span");
  icon.className = "file-picked-icon";
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = "✓";
  const info = document.createElement("span");
  info.className = "file-picked-info";
  info.textContent = file.name + " · " + humanSize(file.size);
  const status = document.createElement("span");
  status.className = "file-picked-status";
  status.textContent = file.size > maxFileSize ? "Больше лимита 25 МБ" : "Файл выбран";
  filePicked.append(icon, info, status);
  filePicked.hidden = false;
  fileScan.disabled = file.size > maxFileSize || file.size === 0;
}

fileInput.addEventListener("change", () => selectFile(fileInput.files[0]));
for (const eventName of ["dragenter", "dragover"]) dropzone.addEventListener(eventName, (event) => {
  event.preventDefault();
  dropzone.classList.add("dragging");
});
for (const eventName of ["dragleave", "drop"]) dropzone.addEventListener(eventName, (event) => {
  event.preventDefault();
  dropzone.classList.remove("dragging");
});
dropzone.addEventListener("drop", (event) => selectFile(event.dataTransfer.files[0]));

async function sha256Hex(buffer) {
  const hash = await crypto.subtle.digest("SHA-256", buffer);
  return [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function containsBytes(bytes, text) {
  const needle = new TextEncoder().encode(text);
  for (let i = 0; i <= bytes.length - needle.length; i += 1) {
    if (bytes[i] !== needle[0]) continue;
    let matched = true;
    for (let j = 1; j < needle.length; j += 1) {
      if (bytes[i + j] !== needle[j]) { matched = false; break; }
    }
    if (matched) return true;
  }
  return false;
}

function asciiAt(bytes, offset, text) {
  if (offset + text.length > bytes.length) return false;
  for (let i = 0; i < text.length; i += 1) {
    if (bytes[offset + i] !== text.charCodeAt(i)) return false;
  }
  return true;
}

function detectFileFormat(bytes) {
  if (bytes.length >= 4 && bytes[0] === 0x4d && bytes[1] === 0x5a) return "Windows-программа";
  if (bytes.length >= 4 && bytes[0] === 0x7f && asciiAt(bytes, 1, "ELF")) return "Linux-программа";
  if (asciiAt(bytes, 0, "%PDF-")) return "PDF";
  if (bytes[0] === 0x89 && asciiAt(bytes, 1, "PNG\r\n\x1a\n")) return "PNG";
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "JPEG";
  if (asciiAt(bytes, 0, "GIF87a") || asciiAt(bytes, 0, "GIF89a")) return "GIF";
  if (asciiAt(bytes, 0, "PK\x03\x04") || asciiAt(bytes, 0, "PK\x05\x06") || asciiAt(bytes, 0, "PK\x07\x08")) return "ZIP/Office";
  if (asciiAt(bytes, 0, "Rar!\x1a\x07")) return "RAR";
  if (bytes[0] === 0x37 && bytes[1] === 0x7a && bytes[2] === 0xbc && bytes[3] === 0xaf) return "7-Zip";
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) return "GZIP";
  if (bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0) return "Microsoft Office";
  if (asciiAt(bytes, 0, "RIFF") && asciiAt(bytes, 8, "WEBP")) return "WebP";
  return "не определён по сигнатуре";
}

function extensionFormat(name) {
  const extension = name.toLowerCase().split(".").pop();
  const formats = {
    pdf: "PDF", png: "PNG", jpg: "JPEG", jpeg: "JPEG", gif: "GIF", webp: "WebP",
    zip: "ZIP/Office", docx: "ZIP/Office", xlsx: "ZIP/Office", pptx: "ZIP/Office",
    exe: "Windows-программа", dll: "Windows-программа", scr: "Windows-программа",
    "7z": "7-Zip", rar: "RAR", gz: "GZIP"
  };
  return formats[extension] || "";
}

function localFileReport(file, bytes) {
  const eicar = containsBytes(bytes, "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!");
  const format = detectFileFormat(bytes);
  const risks = [];
  if (suspiciousExtensions.test(file.name)) {
    risks.push("Это активный или исполняемый формат. Открывайте файл только если доверяете источнику.");
  }
  if (format === "Windows-программа" || format === "Linux-программа") {
    risks.push("Содержимое похоже на запускаемую программу.");
  }
  const expectedFormat = extensionFormat(file.name);
  if (expectedFormat && format !== "не определён по сигнатуре" && expectedFormat !== format) {
    risks.push("Расширение не совпадает с сигнатурой содержимого (" + format + ").");
  }
  return { eicar, format, risks };
}

function renderFileReport(local, digest) {
  const output = $("#file-result");
  const meta = "Формат: " + local.format + " · SHA-256: " + digest;
  const action = {
    href: "https://www.virustotal.com/gui/file/" + digest,
    label: "Открыть отчёт VirusTotal по SHA-256"
  };
  if (local.eicar) {
    return renderResult(output, "warn", "Распознана тестовая сигнатура EICAR", [
      "Это специальный безвредный тестовый файл для проверки реакции защитных программ.",
      "ScamGuard не запускает файл и не отправляет его на сервер."
    ], meta, action);
  }
  if (local.risks.length) {
    return renderResult(output, "warn", "Обнаружены признаки для осторожности", [
      ...local.risks,
      "Это проверка формата и сигнатур, а не полноценное обнаружение всех вирусов."
    ], meta, action);
  }
  return renderResult(output, "safe", "Явных признаков вируса не найдено", [
    "В локальной проверке формат и расширение файла согласуются; тестовая сигнатура EICAR не обнаружена.",
    "Это предварительная проверка, а не полный антивирусный анализ. Неизвестные угрозы могут остаться незамеченными.",
    "Для дополнительной проверки можно открыть публичный отчёт VirusTotal по SHA-256. Передаётся только хеш, не сам файл."
  ], meta, action);
}

$("#file-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!selectedFile) return;
  if (!selectedFile.size) return renderResult($("#file-result"), "warn", "Файл пустой", "Выберите непустой файл.");
  if (selectedFile.size > maxFileSize) return renderResult($("#file-result"), "warn", "Файл больше 25 МБ", "Выберите файл размером до 25 МБ.");

  fileScan.disabled = true;
  fileScan.textContent = "Анализируем…";
  try {
    const buffer = await selectedFile.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const digest = await sha256Hex(buffer);
    const local = localFileReport(selectedFile, bytes);
    renderFileReport(local, digest);
  } catch {
    renderResult($("#file-result"), "warn", "Не удалось прочитать файл", "Попробуйте выбрать файл ещё раз.");
  } finally {
    fileScan.disabled = !selectedFile || !selectedFile.size || selectedFile.size > maxFileSize;
    fileScan.innerHTML = 'Проверить файл <span>→</span>';
  }
});
