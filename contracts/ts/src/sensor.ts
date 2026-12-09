/**
 * Milestone 2 sensor contract (architecture 15). Types and constants only plus a
 * pure helper - tree-shakeable, safe for the sensor bundle to import types from.
 * Mirrors internal/contract/sensor.go and decision/signal/attrs.go.
 */

/** Data block the sensor page carries as `<script id="ab-boot" type="application/json">`. */
export interface SensorBootstrap {
  /** Ticket: base64url(json) + "." + base64url(HMAC). */
  t: string;
  /** Standard-base64 AES-256-GCM key. */
  k: string;
  /** "stun:host:port" or null when STUN is disabled. */
  s: string | null;
}

export const SensorPagePrefix = "/__ab/s/";
export const SensorCollectPath = "/__ab/s/collect";
export const SensorPingPath = "/__ab/s/ping";
export const SensorNoJsPath = "/__ab/s/nojs";
export const SensorBootId = "ab-boot";
/** Sensor page CSP; replace `{N}` with the per-response nonce. */
export const SensorCspTemplate =
  "default-src 'none'; script-src 'nonce-{N}' 'wasm-unsafe-eval'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
export const sensorCsp = (nonce: string): string => SensorCspTemplate.replace("{N}", nonce);

export const TicketTtlSeconds = 60;
export const SnapshotTtlSeconds = 90;
export const SensorJsTtlSeconds = 120;
export const ClearanceTtlSeconds = 30 * 60;
export const MaxEnvelopeBytes = 32 * 1024;
export const MaxPayloadBytes = 24 * 1024;

/** Sensor-phase `rc.Attrs` keys (mirror decision/signal/attrs.go). */
export const AttrSensorStatus = "sensor_status";
export const AttrSubresJs = "subres_js";
export const AttrCookiePersisted = "cookie_persisted";
export const AttrIpChanged = "ip_changed";
export const AttrJa4Sensor = "ja4_sensor";
export const AttrTcpRttMs = "tcp_rtt_ms";
export const AttrDeviceHash = "device_hash";

export type SensorStatus = "ok" | "invalid" | "nojs" | "error" | "no_webcrypto";
export type SubresJs = "seen" | "missing";

/** JSON part of a sensor ticket. */
export interface SensorTicket {
  tid: string;
  rid: string;
  lid: string;
  iph: string;
  /** Unix seconds. */
  exp: number;
}

/** Clearance v2 cookie payload. */
export interface ClearancePayload {
  iph: string;
  did: string;
  dh: string;
  exp: number;
}

export type SensorMode = "auto" | "always" | "adaptive" | "off";
export type EffectiveSensorMode = Exclude<SensorMode, "auto">;

/**
 * Effective sensor mode (architecture 15.7): challengeType "none" forces off;
 * explicit always/adaptive/off win; auto/absent resolves by mode
 * (strict, balanced -> always; permissive -> adaptive).
 */
export function resolveSensorMode(
  mode: string,
  sensor: string | undefined | null,
  challengeType: string,
): EffectiveSensorMode {
  if (challengeType === "none") return "off";
  if (sensor === "always" || sensor === "adaptive" || sensor === "off") return sensor;
  return mode === "permissive" ? "adaptive" : "always";
}
