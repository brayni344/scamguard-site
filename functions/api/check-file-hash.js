function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

async function readJsonWithinLimit(request, maxBytes) {
  const reader = request.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      throw new RangeError("request_too_large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(bytes));
}

export async function onRequestPost({ request, env }) {
  if (!env.VIRUSTOTAL_API_KEY) return json({ status: "unavailable", error: "scanner_not_configured" }, 503);
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 2048) return json({ status: "unavailable", error: "request_too_large" }, 413);

  let input;
  try { input = await readJsonWithinLimit(request, 2048); }
  catch (error) {
    if (error instanceof RangeError) return json({ status: "unavailable", error: "request_too_large" }, 413);
    return json({ status: "unavailable", error: "invalid_json" }, 400);
  }

  const sha256 = typeof input?.sha256 === "string" ? input.sha256.toLowerCase() : "";
  if (!/^[a-f0-9]{64}$/.test(sha256)) return json({ status: "unavailable", error: "invalid_hash" }, 400);

  let response;
  try {
    response = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
      headers: { Accept: "application/json", "x-apikey": env.VIRUSTOTAL_API_KEY },
      signal: AbortSignal.timeout(10000)
    });
  } catch (error) {
    const reason = error?.name === "TimeoutError" || error?.name === "AbortError" ? "timeout" : "network";
    return json({ status: "unavailable", error: "scanner_unreachable", reason }, 502);
  }

  if (response.status === 404) return json({ status: "not_found" });
  if (response.status === 429) return json({ status: "unavailable", error: "quota_exceeded" }, 502);
  if (response.status === 401 || response.status === 403) return json({ status: "unavailable", error: "api_key_rejected" }, 502);
  if (!response.ok) return json({ status: "unavailable", error: "scanner_error" }, 502);

  let attributes;
  try { attributes = (await response.json())?.data?.attributes; }
  catch { return json({ status: "unavailable", error: "invalid_scanner_response" }, 502); }
  const stats = attributes?.last_analysis_stats;
  if (!stats || typeof stats !== "object") return json({ status: "not_analyzed" });

  const malicious = Number.isInteger(stats.malicious) ? stats.malicious : 0;
  const suspicious = Number.isInteger(stats.suspicious) ? stats.suspicious : 0;
  const harmless = Number.isInteger(stats.harmless) ? stats.harmless : 0;
  const undetected = Number.isInteger(stats.undetected) ? stats.undetected : 0;
  const total = malicious + suspicious + harmless + undetected;
  if (total === 0) return json({ status: "not_analyzed" });
  if (malicious > 0) return json({ status: "malicious", malicious, suspicious, total });
  if (suspicious > 0) return json({ status: "suspicious", malicious, suspicious, total });
  return json({ status: "no_detections", malicious: 0, suspicious: 0, total });
}
