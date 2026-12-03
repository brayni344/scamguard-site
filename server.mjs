import { createServer } from "node:http";
import { readFile, readFileSync } from "node:fs";
import { extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL(".", import.meta.url));
const PORT = Number(process.env.PORT || 4173);

function readLocalEnv() {
  try {
    const contents = readFileSync(resolve(ROOT, ".env"), "utf8");
    for (const line of contents.split(/\r?\n/)) {
      const match = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
      if (match && !process.env[match[1]]) process.env[match[1]] = match[2].replace(/^['"]|['"]$/g, "");
    }
  } catch { /* .env is optional. */ }
}
readLocalEnv();

const mimeTypes = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".md": "text/markdown; charset=utf-8" };

function sendJson(response, status, body) {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  response.end(JSON.stringify(body));
}

function validWebUrl(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  if (!/^https?:$/.test(url.protocol) || !url.hostname) return null;
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[") && host.endsWith("]")) return null;
  const labels = host.split(".");
  if (labels.some((label) => label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label))) return null;
  return url;
}

async function checkUrl(request, response) {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!apiKey) return sendJson(response, 503, { status: "unavailable", error: "api_not_configured" });

  let rawBody = "";
  for await (const chunk of request) {
    rawBody += chunk;
    if (rawBody.length > 8192) return sendJson(response, 413, { status: "unavailable", error: "request_too_large" });
  }

  let input;
  try { input = JSON.parse(rawBody); } catch { return sendJson(response, 400, { status: "unavailable", error: "invalid_json" }); }
  const url = validWebUrl(input?.url);
  if (!url || url.username || url.password) return sendJson(response, 400, { status: "unavailable", error: "invalid_url" });

  const endpoint = new URL("https://safebrowsing.googleapis.com/v5/urls:search");
  endpoint.searchParams.set("key", apiKey);
  endpoint.searchParams.append("urls", url.href);
  try {
    const result = await fetch(endpoint, { signal: AbortSignal.timeout(8000), headers: { Accept: "application/json" } });
    if (!result.ok) {
      const error = [400, 403].includes(result.status) ? "api_key_rejected" : result.status === 429 ? "quota_exceeded" : "threat_service_error";
      return sendJson(response, 502, { status: "unavailable", error });
    }
    const data = await result.json();
    const threat = Array.isArray(data.threats) ? data.threats[0] : undefined;
    if (threat) return sendJson(response, 200, { status: "threat", threatTypes: threat.threatTypes || [], checkedAt: new Date().toISOString() });
    return sendJson(response, 200, { status: "no_match", checkedAt: new Date().toISOString() });
  } catch {
    return sendJson(response, 502, { status: "unavailable", error: "threat_service_unreachable" });
  }
}

createServer(async (request, response) => {
  const pathname = new URL(request.url, `http://${request.headers.host || "localhost"}`).pathname;
  if (request.method === "POST" && pathname === "/api/check-url") return checkUrl(request, response);
  if (request.method !== "GET" && request.method !== "HEAD") return sendJson(response, 405, { error: "method_not_allowed" });

  const requested = pathname === "/" ? "index.html" : decodeURIComponent(pathname).replace(/^\/+/, "");
  const filePath = resolve(ROOT, requested);
  if (filePath !== ROOT && !filePath.startsWith(ROOT + sep)) {
    response.writeHead(403); response.end("Forbidden"); return;
  }
  readFile(filePath, (error, content) => {
    if (error) { response.writeHead(404); response.end("Not found"); return; }
    response.writeHead(200, { "Content-Type": mimeTypes[extname(filePath)] || "application/octet-stream", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" });
    response.end(request.method === "HEAD" ? undefined : content);
  });
}).listen(PORT, "127.0.0.1", () => {
  console.log(`ScamGuard открыт на http://127.0.0.1:${PORT}`);
  if (!process.env.GOOGLE_SAFE_BROWSING_API_KEY) console.log("Онлайн-проверка выключена: добавьте ключ в .env.");
});
