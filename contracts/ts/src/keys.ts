/** Redis keys, channels and NATS subjects. Mirrors internal/contract/keys.go and contracts/redis.md. */
export const DefaultHostKey = "_default";
export const ConfigEventsChannel = "ab:config:events";
/** Prefix of the per-org whitelist sets (`ab:whitelist:cidrs:{orgId}`); also the legacy global key without the suffix. */
export const WhitelistSetPrefix = "ab:whitelist:cidrs:";
/** Legacy single global whitelist key (pre CC-1). The API deletes it on resync; never written any more. */
export const LegacyWhitelistSetKey = "ab:whitelist:cidrs";
/** Pseudo org id of the platform-wide whitelist set (ops only, never writable through the org API). */
export const GLOBAL_ORG_ID = "_global";
export const WhitelistVersionKey = "ab:whitelist:version";
export const ConfigVersionKey = "ab:config:version";
export const DecisionSubject = "ab.events.decision.v1";
export const EventsStream = "AB_EVENTS";
export const EventsSubjects = "ab.events.>";
export const IngestConsumer = "ab-ingest";
export const ProxyKeyPrefix = "ab:px:";

export function hostKey(host: string): string {
  return host === "" ? DefaultHostKey : host.toLowerCase();
}
export const linkKey = (host: string, slug: string): string => `ab:link:${hostKey(host)}:${slug}`;
/** Per-org whitelist SET key (CC-1). */
export const whitelistKey = (orgId: string): string => `${WhitelistSetPrefix}${orgId}`;
export const linkIdKey = (linkId: string): string => `ab:linkid:${linkId}`;
export const clicksKey = (linkId: string): string => `ab:link:clicks:${linkId}`;
export const domainKey = (host: string): string => `ab:domain:${host.toLowerCase()}`;
export const flaggedKey = (ipHash: string): string => `ab:ip:flagged:${ipHash}`;
export const challengeNonceKey = (nonce: string): string => `ab:chal:used:${nonce}`;

export type ConfigEventType =
  "link.upsert" | "link.delete" | "domain.upsert" | "domain.delete" | "whitelist.changed";

/** Message published on ConfigEventsChannel. */
export interface ConfigEvent {
  type: ConfigEventType;
  host?: string;
  slug?: string;
  linkId?: string;
  /** Set on `whitelist.changed` (CC-1): the org whose set changed. */
  orgId?: string;
}

/** Value of ab:domain:{host}. */
export interface DomainConfig {
  orgId: string;
  verified: boolean;
  defaultDecoyUrl: string | null;
}

// ---- Milestone 2 (architecture 15.4, 15.5) ----
/** Snapshot of the phase-1 decision, STRING JSON, TTL 90 s, read with GETDEL. */
export const sensorSnapshotKey = (tid: string): string => `ab:sensor:t:${tid}`;
/** Marks that a device fetched the sensor script, TTL 120 s. */
export const sensorJsKey = (deviceId: string): string => `ab:sensor:js:${deviceId}`;
/** Device history HASH {first,last,n,human,bot}, TTL 30 d. */
export const deviceKey = (dh: string): string => `ab:dh:${dh}`;
/** HyperLogLog of ipHashes seen for a device hash, TTL 24 h. */
export const deviceIpsKey = (dh: string): string => `ab:dh:ips:${dh}`;
/** HyperLogLog of device hashes seen for an ipHash, TTL 1 h. */
export const deviceByIpKey = (ipHash: string): string => `ab:dh:byip:${ipHash}`;
/** Set when a device was decided bot with Risk >= 90, TTL 30 d. */
export const deviceFlaggedKey = (dh: string): string => `ab:dh:flagged:${dh}`;
