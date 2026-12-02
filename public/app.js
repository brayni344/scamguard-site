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

function renderResult(element, kind, title, details, meta = "") {
  element.className = `result ${kind}`;
  element.replaceChildren();
  const heading = document.createElement("div");
  heading.className = "result-heading";
  const badge = document.createElement("span");
  badge.className = "result-badge";
  badge.textContent = kind === "safe" ? "✓" : kind === "danger" ? "!" : "?";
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
  if (level === "unknown") reasons.push("Локальная проверка не обнаружила очевидных подозрительных признаков. Это не подтверждает безопасность ссылки.");
  else reasons.push("Это предварительный анализ признаков; без актуальной базы угроз нельзя подтвердить, что сайт вредоносный или безопасный.");
  return { level, title, reasons, meta: `Домен: ${host}` };
}

$("#link-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const result = assessUrl($("#url-input").value);
  const output = $("#link-result");
  if (result.error) return renderResult(output, "warn", "Нужна ссылка", result.error);
  if (result.level === "danger" || !$("#online-check").checked) {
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
      const details = [...result.reasons, "Google Safe Browsing выполнил проверку и не нашёл адрес в списках известных угроз. Это положительный результат, но он не гарантирует, что сайт безопасен: новые угрозы могут ещё не попасть в базу."];
      renderResult(output, "safe", "В базе известных угроз совпадений нет", details, result.meta);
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
      renderResult(output, result.level === "warn" ? "warn" : "unknown", "Безопасность не подтверждена", [...result.reasons, explanation], result.meta);
    }
  } catch {
    renderResult(output, result.level === "warn" ? "warn" : "unknown", "Онлайн-проверка недоступна", [...result.reasons, "Список угроз не ответил. Ссылка не считается проверенной или безопасной."], result.meta);
  } finally {
    button.disabled = false;
    button.innerHTML = 'Проверить ссылку <span>→</span>';
  }
});

$("#demo-link").addEventListener("click", () => {
  $("#url-input").value = "https://virus.com/po-seti/backrooms_escape_together";
  $("#online-check").checked = false;
  $("#link-result").hidden = true;
  $("#url-input").focus();
});

$("#google-test-link").addEventListener("click", () => {
  $("#url-input").value = "https://testsafebrowsing.appspot.com/s/phishing.html";
  $("#online-check").checked = false;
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
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
}

function selectFile(file) {
  selectedFile = file || null;
  $("#file-result").hidden = true;
  if (!file) { filePicked.hidden = true; fileScan.disabled = true; return; }
  filePicked.replaceChildren();
  const name = document.createElement("span");
  name.textContent = `${file.name} · ${humanSize(file.size)}`;
  const status = document.createElement("span");
  status.textContent = file.size > maxFileSize ? "Файл больше 25 МБ" : "Готов к анализу";
  filePicked.append(name, status);
  filePicked.hidden = false;
  fileScan.disabled = file.size > maxFileSize;
}

fileInput.addEventListener("change", () => selectFile(fileInput.files[0]));
for (const eventName of ["dragenter", "dragover"]) dropzone.addEventListener(eventName, (event) => { event.preventDefault(); dropzone.classList.add("dragging"); });
for (const eventName of ["dragleave", "drop"]) dropzone.addEventListener(eventName, (event) => { event.preventDefault(); dropzone.classList.remove("dragging"); });
dropzone.addEventListener("drop", (event) => selectFile(event.dataTransfer.files[0]));

async function sha256Hex(buffer) {
  const hash = await crypto.subtle.digest("SHA-256", buffer);
  return [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

$("#file-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!selectedFile) return;
  if (selectedFile.size > maxFileSize) return renderResult($("#file-result"), "warn", "Файл слишком большой", "Выберите файл размером до 25 МБ.");
  fileScan.disabled = true;
  fileScan.textContent = "Анализируем…";
  try {
    const buffer = await selectedFile.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const content = new TextDecoder("latin1").decode(bytes);
    const isEicar = content.includes("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!");
    const risks = [];
    if (isEicar) risks.push("Файл содержит тестовую сигнатуру EICAR, которую антивирусы используют для безопасной проверки.");
    if (suspiciousExtensions.test(selectedFile.name)) risks.push("Расширение файла указывает на исполняемый или потенциально активный формат.");
    const digest = await sha256Hex(buffer);
    const result = $("#file-result");
    if (isEicar) {
      renderResult(result, "danger", "Найдена тестовая сигнатура EICAR", risks, `SHA-256: ${digest}`);
    } else if (risks.length) {
      renderResult(result, "warn", "Есть признаки для осторожности", [...risks, "Содержимое не проверялось полноценным антивирусным движком."], `SHA-256: ${digest}`);
    } else {
      renderResult(result, "unknown", "Безопасность файла не подтверждена", [
        "В ограниченной проверке не найдена тестовая сигнатура EICAR и нет опасного расширения файла.",
        "Полноценный антивирусный движок не запускался. Неизвестный или скрытый вредоносный код может остаться незамеченным.",
        "Не открывайте файл, если не доверяете источнику."
      ], `SHA-256: ${digest}`);
    }
  } catch {
    renderResult($("#file-result"), "warn", "Не удалось прочитать файл", "Попробуйте выбрать файл ещё раз.");
  } finally {
    fileScan.disabled = !selectedFile || selectedFile.size > maxFileSize;
    fileScan.innerHTML = 'Проверить файл <span>→</span>';
  }
});
