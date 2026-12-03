const json = (value, status = 200) => new Response(JSON.stringify(value), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});

export async function onRequestPost({ request, env }) {
  if (!env.VIRUSTOTAL_API_KEY) return json({ status: "unavailable", message: "VirusTotal не настроен на сервере." }, 503);
  let body;
  try { body = await request.json(); } catch { return json({ status: "invalid", message: "Некорректный запрос." }, 400); }
  const id = String(body.analysisId || "");
  // VirusTotal analysis IDs may be URL-safe or standard Base64, including +, / and = padding.
  if (!/^[A-Za-z0-9_+/=-]{1,512}$/.test(id)) return json({ status: "invalid", message: "Некорректный идентификатор анализа." }, 400);
  try {
    const response = await fetch(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(id)}`, {
      headers: { "x-apikey": env.VIRUSTOTAL_API_KEY }
    });
    if (!response.ok) return json({ status: response.status === 429 ? "quota" : "unavailable",
      message: response.status === 429 ? "Достигнут лимит VirusTotal." : "Не удалось получить результат VirusTotal." }, 502);
    const data = await response.json();
    const attr = data.data?.attributes || {};
    if (attr.status !== "completed") return json({ status: "processing", analysisId: id, message: "VirusTotal продолжает анализ." });
    const stats = attr.stats || {};
    const sha256 = data.meta?.file_info?.sha256 || attr.meta?.file_info?.sha256;
    return json({ status: "found", malicious: Number(stats.malicious || 0), suspicious: Number(stats.suspicious || 0),
      harmless: Number(stats.harmless || 0), undetected: Number(stats.undetected || 0),
      reportUrl: sha256 ? `https://www.virustotal.com/gui/file/${sha256}` : undefined });
  } catch { return json({ status: "unavailable", message: "Не удалось получить результат VirusTotal." }, 502); }
}
