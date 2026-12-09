import type { Db } from "../db/index.js";
import { auditLog } from "../db/schema.js";
import { uuidv7 } from "./uuid.js";

type Tx = Pick<Db, "insert">;

export interface AuditInput {
  orgId: string;
  actorId: string;
  action: string;
  entityType: string;
  entityId: string;
  diff?: Record<string, unknown> | null;
}

const SECRET_KEYS = /pass(word)?|secret|token|hash|cookie|authorization/i;

/** Deep-copy a diff, replacing values of secret-looking keys. Audit diffs never carry secrets. */
export function redact(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [
        k,
        SECRET_KEYS.test(k) ? "[redacted]" : redact(v),
      ]),
    );
  }
  return value;
}

/** Record an audit entry (use inside the mutation's transaction). */
export async function writeAudit(tx: Tx, e: AuditInput): Promise<void> {
  await tx.insert(auditLog).values({
    id: uuidv7(),
    orgId: e.orgId,
    actorId: e.actorId,
    action: e.action,
    entityType: e.entityType,
    entityId: e.entityId,
    diff: e.diff ? (redact(e.diff) as Record<string, unknown>) : null,
  });
}

/** Shallow before/after diff of the listed keys that actually changed. */
export function diffOf(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
): { before: Record<string, unknown>; after: Record<string, unknown> } {
  const b: Record<string, unknown> = {};
  const a: Record<string, unknown> = {};
  for (const k of Object.keys(after)) {
    if (JSON.stringify(before[k]) !== JSON.stringify(after[k])) {
      b[k] = before[k];
      a[k] = after[k];
    }
  }
  return { before: b, after: a };
}
