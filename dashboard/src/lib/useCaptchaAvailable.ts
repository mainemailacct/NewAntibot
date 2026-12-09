"use client";

import { api, unwrap } from "./api";
import { useAsync } from "./useAsync";

/** Whether the organisation has an external CAPTCHA provider; undefined while loading or when it cannot be read. */
export function useCaptchaAvailable(): boolean | undefined {
  const org = useAsync(() => unwrap(api.GET("/org")), []);
  return org.data ? org.data.captcha.provider !== "none" : undefined;
}
