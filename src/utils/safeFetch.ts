/**
 * Universal safe fetch and JSON response parser with in-memory Bearer token support.
 * Protects against HTML error pages (404, 502, 503, "The page cannot be found...")
 * that cause "SyntaxError: Unexpected token 'T', 'The page c'... is not valid JSON".
 *
 * Security: Session tokens are held strictly in memory (never localStorage/sessionStorage).
 */

let inMemoryAuthToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryAuthToken = token && token.trim() ? token.trim() : null;
}

export function getAuthToken(): string | null {
  return inMemoryAuthToken;
}

export function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  if (inMemoryAuthToken) {
    headers["Authorization"] = `Bearer ${inMemoryAuthToken}`;
  }
  return headers;
}

function mergeInitWithAuth(init?: RequestInit): RequestInit {
  const headers = new Headers(init?.headers || {});
  if (inMemoryAuthToken && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${inMemoryAuthToken}`);
  }
  return { ...init, headers };
}

export async function apiFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  return fetch(input, mergeInitWithAuth(init));
}

export async function safeFetchJson<T = any>(
  input: RequestInfo | URL,
  init?: RequestInit,
  defaultErrorMessage = "Ocorreu uma falha na comunicação com o servidor."
): Promise<T> {
  const response = await fetch(input, mergeInitWithAuth(init));
  const rawText = await response.text();
  let parsed: any = null;
  let isValidJson = false;

  if (rawText) {
    try {
      parsed = JSON.parse(rawText);
      isValidJson = true;
    } catch {
      isValidJson = false;
    }
  }

  if (!response.ok) {
    if (isValidJson && parsed && (parsed.error || parsed.message)) {
      throw new Error(parsed.error || parsed.message);
    }
    if (
      rawText.toLowerCase().includes("the page") ||
      rawText.includes("<!DOCTYPE") ||
      rawText.includes("<html")
    ) {
      throw new Error(
        `O servidor ou rota da API não está disponível (HTTP ${response.status}). Por favor, tente novamente.`
      );
    }
    throw new Error(rawText.slice(0, 150) || defaultErrorMessage);
  }

  if (isValidJson) {
    return parsed as T;
  }

  if (!rawText) {
    return {} as T;
  }

  throw new Error(defaultErrorMessage);
}

/**
 * Non-throwing safe JSON parser for optional/background queries (returns fallback on any error)
 */
export async function safeFetchJsonQuiet<T = any>(
  input: RequestInfo | URL,
  init?: RequestInit,
  fallback: T = {} as T
): Promise<T> {
  try {
    const res = await fetch(input, mergeInitWithAuth(init));
    if (!res.ok) return fallback;
    const contentType = res.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) return fallback;
    return await res.json().catch(() => fallback);
  } catch {
    return fallback;
  }
}
