import app, { ensureInitialized } from "../server";

async function handler(req: any, res: any) {
  try {
    await ensureInitialized();
    return app(req, res);
  } catch (err: any) {
    console.error("[VERCEL API ERROR]", err?.stack || err?.message || err);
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

module.exports = handler;
