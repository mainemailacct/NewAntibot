"use client";

import { api, unwrap } from "./api";
import { useAsync } from "./useAsync";
import type { Domain } from "./types";

/** Whether the organisation has an external CAPTCHA provider; undefined while loading or when it cannot be read. */
export function useCaptchaAvailable(): boolean | undefined {
  const org = useAsync(() => unwrap(api.GET("/org")), []);
  return org.data ? org.data.captcha.provider !== "none" : undefined;
}

/** The organisation's verified custom domains, usable as a link's host; [] while loading or when it cannot be read. */
export function useVerifiedDomains(): Domain[] {
  const domains = useAsync(() => unwrap(api.GET("/domains", { params: { query: { limit: 100 } } })), []);
  return domains.data?.items.filter((d) => d.status === "verified") ?? [];
}
