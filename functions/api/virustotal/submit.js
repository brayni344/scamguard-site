const json = (value, status = 200) => new Response(JSON.stringify(value), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});

export async function onRequestPost({ request, env }) {
  if (!env.VIRUSTOTAL_API_KEY) return json({ status: "unavailable", message: "VirusTotal не настроен на сервере." }, 503);
  const declared = Number(request.headers.get("content-length") || 0);
  if (!declared || declared > 20 * 1024 * 1024) return json({ status: "too_large", message: "Разрешены файлы размером до 20 МБ." }, 413);
  const bytes = await request.arrayBuffer();
  if (!bytes.byteLength || bytes.byteLength > 20 * 1024 * 1024) return json({ status: "too_large", message: "Файл пустой или превышает 20 МБ." }, 413);
  const name = decodeURIComponent(request.headers.get("x-file-name") || "upload.bin").replace(/[\\/\r\n]/g, "_").slice(0, 150);
  const form = new FormData();
  form.append("file", new Blob([bytes], { type: "application/octet-stream" }), name);
  try {
    const response = await fetch("https://www.virustotal.com/api/v3/files", { method: "POST", headers: { "x-apikey": env.VIRUSTOTAL_API_KEY }, body: form });
    if (!response.ok) return json({ status: response.status === 429 ? "quota" : "unavailable", message: response.status === 429 ? "Достигнут лимит VirusTotal." : "VirusTotal не принял файл." }, 502);
    const data = await response.json();
    return json({ status: "processing", analysisId: data.data?.id, message: "Файл передан в VirusTotal; анализ выполняется." });
  } catch { return json({ status: "unavailable", message: "Не удалось передать файл в VirusTotal." }, 502); }
}
