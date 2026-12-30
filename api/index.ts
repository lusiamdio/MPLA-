import type { IncomingMessage, ServerResponse } from "http";
import app, { ensureInitialized } from "../server";

export default async function handler(req: IncomingMessage, res: ServerResponse) {
  await ensureInitialized();
  return app(req as any, res as any);
}
