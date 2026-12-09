import type { DecisionAction } from "./types";

/**
 * Semantic colours. Values are CSS custom properties defined in globals.css so
 * light and dark themes both resolve correctly (also inside SVG fills).
 */
export const HUMAN = "var(--c-human)";
export const BOT = "var(--c-bot)";
export const CHALLENGED = "var(--c-challenged)";

export const CATEGORY_ORDER = [
  "datacenter",
  "headless",
  "residential_proxy",
  "proxy",
  "click_farm",
  "tor",
  "automation_tool",
  "known_bad",
  "unknown_bot",
  "unknown",
] as const;

const CATEGORY_VAR: Record<string, string> = {
  datacenter: "var(--c-cat-datacenter)",
  headless: "var(--c-cat-headless)",
  residential_proxy: "var(--c-cat-residential)",
  proxy: "var(--c-cat-proxy)",
  click_farm: "var(--c-cat-clickfarm)",
  tor: "var(--c-cat-tor)",
  automation_tool: "var(--c-cat-automation)",
  known_bad: "var(--c-cat-knownbad)",
  unknown_bot: "var(--c-cat-unknown)",
  unknown: "var(--c-cat-unknown)",
  verified_agent: "var(--c-cat-verified)",
};

const FALLBACK_VARS = ["var(--c-cat-datacenter)", "var(--c-cat-headless)", "var(--c-cat-residential)", "var(--c-cat-clickfarm)", "var(--c-cat-automation)", "var(--c-cat-knownbad)"];

/** Stable colour per category; categories added by the API later get a deterministic colour from a hash. */
export function categoryColor(cat: string): string {
  const known = CATEGORY_VAR[cat];
  if (known) return known;
  if (!cat) return "var(--c-cat-unknown)";
  let h = 0;
  for (let i = 0; i < cat.length; i++) h = (h * 31 + cat.charCodeAt(i)) >>> 0;
  return FALLBACK_VARS[h % FALLBACK_VARS.length]!;
}

export const CATEGORY_LABEL: Record<string, string> = {
  datacenter: "Datacenter",
  headless: "Headless browser",
  residential_proxy: "Residential proxy",
  proxy: "Open proxy",
  click_farm: "Click farm",
  tor: "Tor",
  automation_tool: "Automation tool",
  known_bad: "Known bad",
  unknown_bot: "Unknown bot",
  unknown: "Unknown",
  verified_agent: "Verified agent",
};

export function categoryLabel(cat: string): string {
  if (!cat || cat === "none") return "—";
  const known = CATEGORY_LABEL[cat];
  if (known) return known;
  const words = cat.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export const ACTION_COLOR: Record<DecisionAction, string> = {
  ALLOW: "var(--c-human)",
  WHITELIST: "var(--c-whitelist)",
  CHALLENGE: "var(--c-challenged)",
  DECEIVE: "var(--c-deceive)",
  BLOCK: "var(--c-bot)",
  NONE: "var(--c-muted)",
};

export const ACTION_LABEL: Record<DecisionAction, string> = {
  ALLOW: "Allowed",
  WHITELIST: "Whitelisted",
  CHALLENGE: "Challenged",
  DECEIVE: "Deceived",
  BLOCK: "Blocked",
  NONE: "None",
};

export function actionColor(a: string): string {
  return ACTION_COLOR[a as DecisionAction] ?? "var(--c-muted)";
}
export function actionLabel(a: string): string {
  return ACTION_LABEL[a as DecisionAction] ?? a;
}

/** Display labels for breakdown values (device type, OS, browser). Unknown keys fall back to title case. */
export const DIM_LABEL: Record<string, string> = {
  // device types
  mobile: "Mobile",
  desktop: "Desktop",
  tablet: "Tablet",
  tv: "TV",
  bot: "Bot",
  // operating systems
  ios: "iOS",
  ipados: "iPadOS",
  macos: "macOS",
  android: "Android",
  windows: "Windows",
  linux: "Linux",
  chromeos: "ChromeOS",
  // browsers
  chrome: "Chrome",
  chromium: "Chromium",
  safari: "Safari",
  firefox: "Firefox",
  edge: "Edge",
  opera: "Opera",
  samsung: "Samsung Internet",
  samsung_internet: "Samsung Internet",
  samsungbrowser: "Samsung Internet",
  brave: "Brave",
  vivaldi: "Vivaldi",
  duckduckgo: "DuckDuckGo",
  ie: "Internet Explorer",
  webview: "WebView",
  headlesschrome: "Headless Chrome",
  other: "Other",
  unknown: "Unknown",
};

/** Label for a device / OS / browser breakdown key; "—" when missing. */
export function dimLabel(key: string): string {
  if (!key) return "—";
  const k = key.toLowerCase();
  if (DIM_LABEL[k]) return DIM_LABEL[k];
  return key.split(/[_\s-]+/).filter(Boolean).map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}
