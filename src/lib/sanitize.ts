/**
 * Safe HTML escaping and URL validation helpers.
 */
export function escapeHtml(value: unknown): string {
  const str = String(value ?? "");
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Allows only http:, https:, mailto:, tel:, and relative/data:image paths.
 */
export function safeUrl(value: unknown, fallback = ""): string {
  const raw = String(value ?? "").trim();
  if (!raw) return fallback;
  if (raw.startsWith("/") || raw.startsWith("#") || raw.startsWith("./") || raw.startsWith("../")) {
    return raw;
  }
  if (/^data:image\/(png|jpeg|jpg|gif|webp|svg\+xml);base64,/i.test(raw)) {
    return raw;
  }
  try {
    const parsed = new URL(raw);
    if (["http:", "https:", "mailto:", "tel:"].includes(parsed.protocol)) {
      return parsed.toString();
    }
  } catch {
    return fallback;
  }
  return fallback;
}
