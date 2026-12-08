// The only way the app talks to the server. Byte arrays travel as base64
// (Go's []byte JSON encoding). Errors become ApiError with the server's code.
import { s } from "./crypto/sodium";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly extra: Record<string, string> = {},
  ) {
    super(code);
    this.name = "ApiError";
  }
}

export const b64 = (u: Uint8Array): string => s().to_base64(u, s().base64_variants.ORIGINAL);
export const unb64 = (x: string): Uint8Array => s().from_base64(x, s().base64_variants.ORIGINAL);

function wire(v: unknown): unknown {
  if (v instanceof Uint8Array) return b64(v);
  if (Array.isArray(v)) return v.map(wire);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, wire(x)]));
  return v;
}

/** Called for 401 responses so the app can go back to sign-in. */
let onUnauthorized: (code: string) => void = () => {};
export function setUnauthorizedHandler(fn: (code: string) => void): void {
  onUnauthorized = fn;
}

export async function api<T = Record<string, unknown>>(method: string, path: string, body?: unknown): Promise<T> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 10_000); // the design's "didn't answer in 10 seconds"
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: { "X-SteelPass": "1", ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? null : JSON.stringify(wire(body)),
      signal: ctl.signal,
    });
  } catch {
    throw new ApiError(0, "offline");
  } finally {
    clearTimeout(timer);
  }
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    throw new ApiError(res.status, "bad_response");
  }
  if (!res.ok) {
    const { error, ...extra } = json as Record<string, string>;
    const err = new ApiError(res.status, error ?? "error", extra);
    if (res.status === 401 && error !== "passkey_not_accepted") onUnauthorized(err.code);
    throw err;
  }
  return json as T;
}

export const get = <T>(path: string) => api<T>("GET", path);
export const post = <T>(path: string, body: unknown = {}) => api<T>("POST", path, body);
