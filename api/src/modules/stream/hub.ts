import type { NatsConnection, Subscription } from "nats";

/**
 * Fields forwarded to SSE clients (a DecisionLogEntry subset; no fingerprints or features). Every later-phase event (sensor, challenge,
 * beacon, honeypot) carries the same `request_id` as its request-phase event and is meant to update that row on the client.
 */
const TRIM = [
  "event_id", "event_type", "ts", "request_id", "link_id", "slug", "action", "outcome", "dest_host", "risk",
  "log_odds", "mode", "category", "is_human", "verified_agent", "whitelisted", "country", "asn", "asn_class",
  "device_type", "os", "browser", "ip_hash", "ja4", "degraded", "signals", "phase", "device_hash", "sensor_ms", "sensor_build",
  "kid", "model_log_odds", "model_version", "model_applied", "pow_ms", "variant",
] as const;

/** Extract the org and the trimmed JSON payload; undefined when the message is not a usable event. */
export function trimEvent(raw: Uint8Array): { orgId: string; json: string } | undefined {
  let ev: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(raw).toString("utf8"));
    if (typeof parsed !== "object" || parsed === null) return undefined;
    ev = parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
  if (typeof ev.org_id !== "string" || !ev.org_id) return undefined;
  const out: Record<string, unknown> = {};
  for (const k of TRIM) if (k in ev) out[k] = ev[k];
  return { orgId: ev.org_id, json: JSON.stringify(out) };
}

/** A connected SSE client with a bounded, drop-oldest buffer and write backpressure handling. */
export class SseClient {
  private queue: string[] = [];
  private blocked = false;
  dropped = 0;
  closed = false;

  constructor(
    readonly orgId: string,
    private readonly out: { write(chunk: string): boolean; once(ev: "drain", cb: () => void): unknown },
    private readonly maxBuffer: number,
  ) {}

  /** Queue a pre-formatted SSE frame; drops the oldest frame when the buffer is full. */
  push(frame: string): void {
    if (this.closed) return;
    if (this.queue.length >= this.maxBuffer) {
      this.queue.shift();
      this.dropped++;
    }
    this.queue.push(frame);
    this.flush();
  }

  private flush(): void {
    while (!this.blocked && !this.closed && this.queue.length) {
      const frame = this.queue.shift() as string;
      let ok = true;
      try {
        ok = this.out.write(frame);
      } catch {
        this.closed = true;
        return;
      }
      if (!ok) {
        this.blocked = true;
        this.out.once("drain", () => {
          this.blocked = false;
          this.flush();
        });
      }
    }
  }
}

/**
 * Fan-out of the decision subject to SSE clients. One shared NATS core subscription exists only while
 * at least one client is connected.
 */
export class StreamHub {
  private clients = new Set<SseClient>();
  private sub: Subscription | undefined;
  private starting: Promise<void> | undefined;

  constructor(
    private readonly getNats: () => Promise<NatsConnection>,
    private readonly subject: string,
  ) {}

  get clientCount(): number {
    return this.clients.size;
  }

  get subscribed(): boolean {
    return this.sub !== undefined;
  }

  async add(client: SseClient): Promise<void> {
    this.clients.add(client);
    try {
      await this.ensureSub();
    } catch (err) {
      this.clients.delete(client);
      throw err;
    }
  }

  remove(client: SseClient): void {
    client.closed = true;
    this.clients.delete(client);
    if (this.clients.size === 0 && this.sub) {
      this.sub.unsubscribe();
      this.sub = undefined;
    }
  }

  /** Drop every client and the subscription (app shutdown). */
  closeAll(): void {
    for (const c of this.clients) c.closed = true;
    this.clients.clear();
    this.sub?.unsubscribe();
    this.sub = undefined;
  }

  private ensureSub(): Promise<void> {
    if (this.sub) return Promise.resolve();
    this.starting ??= this.getNats()
      .then((nc) => {
        if (this.clients.size === 0) return;
        const sub = nc.subscribe(this.subject);
        this.sub = sub;
        void (async () => {
          for await (const m of sub) this.dispatch(m.data);
        })();
      })
      .finally(() => {
        this.starting = undefined;
      });
    return this.starting;
  }

  private dispatch(data: Uint8Array): void {
    const ev = trimEvent(data);
    if (!ev) return;
    const frame = `event: decision\ndata: ${ev.json}\n\n`;
    for (const c of this.clients) if (c.orgId === ev.orgId) c.push(frame);
  }
}
