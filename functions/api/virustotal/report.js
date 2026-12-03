const json = (value, status = 200) => new Response(JSON.stringify(value), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});

export async function onRequestPost({ request, env }) {
  if (!env.VIRUSTOTAL_API_KEY) return json({ status: "unavailable", message: "VirusTotal не настроен на сервере." }, 503);
  let body;
  try { body = await request.json(); } catch { return json({ status: "invalid", message: "Некорректный запрос." }, 400); }
  const sha256 = String(body.sha256 || "").toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(sha256)) return json({ status: "invalid", message: "Ожидается SHA-256 файла." }, 400);
  try {
    const response = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, { headers: { "x-apikey": env.VIRUSTOTAL_API_KEY } });
    if (response.status === 404) return json({ status: "not_found", message: "Хеша нет в базе VirusTotal. Это неизвестный результат, а не подтверждение безопасности." });
    if (response.status === 429) return json({ status: "quota", message: "Достигнут лимит запросов VirusTotal. Попробуйте позже." }, 429);
    if (response.status === 401 || response.status === 403) return json({ status: "key_rejected", message: "VirusTotal отклонил API-ключ." }, 502);
    if (!response.ok) return json({ status: "unavailable", message: "VirusTotal временно недоступен." }, 502);
    const data = await response.json();
    return json(toResult(data.data?.attributes?.last_analysis_stats, sha256));
  } catch { return json({ status: "unavailable", message: "Не удалось связаться с VirusTotal." }, 502); }
}

function toResult(stats = {}, sha256) {
  return { status: "found", malicious: Number(stats.malicious || 0), suspicious: Number(stats.suspicious || 0),
    harmless: Number(stats.harmless || 0), undetected: Number(stats.undetected || 0),
    reportUrl: `https://www.virustotal.com/gui/file/${sha256}` };
}
