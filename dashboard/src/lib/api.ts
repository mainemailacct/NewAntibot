import createClient from "openapi-fetch";
import type { paths } from "@/generated/openapi";

/** Typed API client; requests go through the Next rewrite `/api/*` -> `${AB_API_URL}/v1/*`. */
export const api = createClient<paths>({ baseUrl: "/api" });

export interface ApiError {
  status: number;
  code: string;
  message: string;
  details: Record<string, unknown>;
}

/** Normalises an openapi-fetch error payload into an ApiError. */
export function toApiError(status: number, body: unknown): ApiError {
  const e = (body as { error?: { code?: string; message?: string; details?: Record<string, unknown> } } | undefined)
    ?.error;
  return {
    status,
    code: e?.code ?? (status === 0 ? "network" : "error"),
    message: e?.message ?? (status === 0 ? "Network error. Check your connection." : `Request failed (${status})`),
    details: e?.details ?? {},
  };
}

/** Unwraps an openapi-fetch result, throwing an ApiError on failure. */
export async function unwrap<T>(
  p: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  let res;
  try {
    res = await p;
  } catch {
    throw toApiError(0, undefined);
  }
  if (res.error !== undefined || res.data === undefined) {
    if (res.response.ok) return undefined as T; // 204 / empty body
    throw toApiError(res.response.status, res.error);
  }
  return res.data;
}

export function isApiError(e: unknown): e is ApiError {
  return typeof e === "object" && e !== null && "status" in e && "code" in e && "message" in e;
}

export function errorMessage(e: unknown): string {
  return isApiError(e) ? e.message : "Something went wrong. Please try again.";
}
