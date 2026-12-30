import { createRequire } from "module";

const require = createRequire(import.meta.url);
const serverHandler = require("./_server.cjs");

export default async function handler(req, res) {
  try {
    const rawUrl = req.url || "/";
    const qIndex = rawUrl.indexOf("?");
    const pathname = qIndex >= 0 ? rawUrl.slice(0, qIndex) : rawUrl;
    const search = qIndex >= 0 ? rawUrl.slice(qIndex + 1) : "";
    const params = new URLSearchParams(search);
    const forwardedPath = params.get("__path");

    if (forwardedPath !== null) {
      params.delete("__path");
      const remaining = params.toString();
      const normalizedPath = forwardedPath.replace(/^\/+/, "");
      req.url = `/api/${normalizedPath}${remaining ? `?${remaining}` : ""}`;
    } else if (pathname === "/api/index" && req.headers["x-matched-path"]) {
      const matched = String(req.headers["x-matched-path"]);
      if (matched.startsWith("/api/") && matched !== "/api/index") {
        req.url = `${matched}${search ? `?${search}` : ""}`;
      }
    }

    return await serverHandler(req, res);
  } catch (err) {
    console.error("[VERCEL HANDLER ERROR]", err?.stack || err?.message || err);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: "Erro interno no servidor API.",
          success: false
        })
      );
    }
  }
}
