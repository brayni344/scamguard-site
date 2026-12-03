const allowedOrigins = new Set([
  "https://brayni344.github.io",
  "https://scamguard-site.pages.dev"
]);

function json(body, status = 200, request) {
  const origin = request?.headers.get("origin") || "";
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Vary": "Origin"
  };
  if (allowedOrigins.has(origin)) headers["Access-Control-Allow-Origin"] = origin;
  return new Response(JSON.stringify(body), {
    status,
    headers
  });
}

export async function onRequestOptions({ request }) {
  const origin = request.headers.get("origin") || "";
  if (!allowedOrigins.has(origin)) return new Response(null, { status: 403 });
  return new Response(null, { status: 204, headers: {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  } });
}

function parsePublicWebUrl(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  if (!/^https?:$/.test(url.protocol) || !url.hostname || url.username || url.password) return null;
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[") && host.endsWith("]")) return null;
  const labels = host.split(".");
  if (labels.some((label) => label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label))) return null;
  return url;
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
  if (!env.GOOGLE_SAFE_BROWSING_API_KEY) return json({ status: "unavailable", error: "api_not_configured" }, 503, request);
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 8192) return json({ status: "unavailable", error: "request_too_large" }, 413, request);

  let input;
  try { input = await readJsonWithinLimit(request, 8192); }
  catch (error) {
    if (error instanceof RangeError) return json({ status: "unavailable", error: "request_too_large" }, 413, request);
    return json({ status: "unavailable", error: "invalid_json" }, 400, request);
  }
  const isBatch = Array.isArray(input?.urls);
  const values = isBatch ? input.urls : [input?.url];
  if (values.length < 1 || values.length > 5) return json({ status: "unavailable", error: "invalid_url_count" }, 400, request);
  const urls = values.map(parsePublicWebUrl);
  if (urls.some((url) => !url)) return json({ status: "unavailable", error: "invalid_url" }, 400, request);

  const endpoint = new URL("https://safebrowsing.googleapis.com/v4/threatMatches:find");
  endpoint.searchParams.set("key", env.GOOGLE_SAFE_BROWSING_API_KEY);
  let response;
  try {
    response = await fetch(endpoint, {
      method: "POST",
      signal: AbortSignal.timeout(8000),
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        client: { clientId: "scamguard", clientVersion: "1.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: urls.map((url) => ({ url: url.href }))
        }
      })
    });
  } catch (error) {
    const reason = error?.name === "TimeoutError" || error?.name === "AbortError" ? "timeout" : "network";
    return json({ status: "unavailable", error: "threat_service_unreachable", reason }, 502, request);
  }
  if (!response.ok) {
    let upstreamError = {};
    try { upstreamError = (await response.json())?.error || {}; } catch {}
    const rawReasons = [
      ...(Array.isArray(upstreamError.details) ? upstreamError.details.map((item) => item?.reason || item?.metadata?.reason || "") : []),
      ...(Array.isArray(upstreamError.errors) ? upstreamError.errors.map((item) => item?.reason || "") : [])
    ].map((value) => String(value).toUpperCase()).filter((value) => /^[A-Z][A-Z0-9_]{2,63}$/.test(value));
    const details = rawReasons.join(" ");
    const message = String(upstreamError.message || "").toLowerCase();
    const googleStatus = /^[A-Z][A-Z0-9_]{2,63}$/.test(String(upstreamError.status || "")) ? String(upstreamError.status) : undefined;
    const googleCode = Number.isInteger(upstreamError.code) ? upstreamError.code : response.status;
    const googleMessage = String(upstreamError.message || "").replaceAll(env.GOOGLE_SAFE_BROWSING_API_KEY, "[redacted]").replace(/https?:\/\/\S+/gi, "[URL]").replace(/[\r\n\t]+/g, " ").slice(0, 180);
    let error = "threat_service_error";
    if (response.status === 429) error = "quota_exceeded";
    else if (/SERVICE_DISABLED|has not been used|is disabled/.test(details + " " + message)) error = "api_not_enabled";
    else if (/API_KEY_INVALID|api key not valid|invalid api key/.test(details + " " + message)) error = "api_key_invalid";
    else if (/API_KEY_(SERVICE|HTTP_REFERRER|IP_ADDRESS|ANDROID_APP|IOS_APP)_BLOCKED|key.*(restricted|restriction)/.test(details + " " + message)) error = "api_key_restricted";
    else if (/PERMISSION_DENIED|permission denied/.test(details + " " + message)) error = "permission_denied";
    else if ([400, 403].includes(response.status)) error = "request_rejected";
    return json({ status: "unavailable", error, httpStatus: response.status, googleCode, googleStatus, googleReason: rawReasons[0], googleMessage: googleMessage || undefined }, 502, request);
  }

  let data;
  try { data = await response.json(); }
  catch {
    const contentType = response.headers.get("content-type") || "unknown";
    return json({ status: "unavailable", error: "invalid_upstream_response", contentType }, 502, request);
  }
  const matches = Array.isArray(data.matches) ? data.matches : [];
  if (isBatch) return json({ status: "batch", results: urls.map((url) => {
    const found = matches.filter((match) => {
      try { return new URL(match.threat?.url).href === url.href; } catch { return false; }
    });
    return { url: url.href, status: found.length ? "threat" : "no_match",
      threatTypes: [...new Set(found.map((match) => match.threatType).filter((type) => typeof type === "string"))] };
  }) }, 200, request);
  if (matches.length) return json({ status: "threat", threatTypes: [...new Set(matches.map((match) => match.threatType).filter((type) => typeof type === "string"))] }, 200, request);
  return json({ status: "no_match" }, 200, request);
}
