import type { ClickHouseClient } from "@clickhouse/client";
import { createServer, type Server } from "node:http";
import {
  AckPolicy,
  DeliverPolicy,
  headers as natsHeaders,
  RetentionPolicy,
  StorageType,
  type Consumer,
  type ConsumerMessages,
  type JetStreamClient,
  type JetStreamManager,
  type JsMsg,
  type NatsConnection,
} from "nats";
import { Counter, Gauge, Histogram, Registry } from "prom-client";
import { traceBatch } from "../telemetry/ingest-trace.js";
import { runMigrations } from "../clickhouse/migrate.js";
import { parseConversion, parseEvent, parseLoginRisk } from "../clickhouse/event.js";

/** Settings of the ingest worker (stream/subject/consumer names are configurable for test isolation). */
export interface IngestOptions {
  nc: NatsConnection;
  ch: ClickHouseClient;
  database: string;
  stream: string;
  /** Stream subjects, e.g. `ab.events.>`. */
  subjects: string[];
  decisionSubject: string;
  /** `ab.events.conversion.v1` -> `conversions`; unset = not ingested (architecture 16.6). */
  conversionSubject?: string;
  /** `ab.events.login.v1` -> `login_risk_events`; unset = not ingested (architecture 16.7). */
  loginSubject?: string;
  dlqSubject: string;
  /** Durable consumer of the decision events; the other sources use `<consumer>-conversion` / `<consumer>-login`. */
  consumer: string;
  batchSize: number;
  flushMs: number;
  /** `host:port` or `:port`; unset disables the metrics server. Port 0 picks an ephemeral port. */
  metricsAddr?: string;
  log?: (msg: string, fields?: Record<string, unknown>) => void;
  /** Max backoff between ClickHouse retries. */
  maxBackoffMs?: number;
}

export interface IngestHandle {
  /** Stop pulling, flush what is buffered, ack, and close the metrics server. */
  stop: () => Promise<void>;
  registry: Registry;
  /** Bound metrics port (when enabled). */
  metricsPort?: number;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Parse `:9464` / `0.0.0.0:9464` into listen args. */
export function parseAddr(addr: string): { host?: string; port: number } {
  const i = addr.lastIndexOf(":");
  const port = Number(addr.slice(i + 1));
  if (i < 0 || !Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`invalid address: ${addr}`);
  const host = addr.slice(0, i);
  return host ? { host, port } : { port };
}

/** Create or update the events stream and the durable pull consumer. */
export async function ensureStream(jsm: JetStreamManager, o: IngestOptions): Promise<void> {
  const cfg = {
    name: o.stream,
    subjects: o.subjects,
    retention: RetentionPolicy.Limits,
    storage: StorageType.File,
    max_age: 7 * 24 * 3600 * 1e9,
  };
  try {
    await jsm.streams.info(o.stream);
    await jsm.streams.update(o.stream, { subjects: o.subjects });
  } catch (err) {
    if (!/not found/i.test(String((err as Error).message))) throw err;
    await jsm.streams.add(cfg);
  }
  for (const src of sourcesOf(o)) {
    const ccfg = {
      durable_name: src.consumer,
      filter_subject: src.subject,
      ack_policy: AckPolicy.Explicit,
      deliver_policy: DeliverPolicy.All,
      ack_wait: 60 * 1e9,
      max_ack_pending: Math.max(o.batchSize * 5, 1000),
    };
    try {
      await jsm.consumers.add(o.stream, ccfg);
    } catch {
      await jsm.consumers.update(o.stream, src.consumer, { ack_wait: ccfg.ack_wait, max_ack_pending: ccfg.max_ack_pending });
    }
  }
}

interface Source {
  name: string;
  consumer: string;
  subject: string;
  table: string;
  parse: (raw: Uint8Array) => { ok: true; row: object } | { ok: false; reason: string };
}

function sourcesOf(o: IngestOptions): Source[] {
  const out: Source[] = [{ name: "decision", consumer: o.consumer, subject: o.decisionSubject, table: "decision_events", parse: parseEvent }];
  if (o.conversionSubject) out.push({ name: "conversion", consumer: `${o.consumer}-conversion`, subject: o.conversionSubject, table: "conversions", parse: parseConversion });
  if (o.loginSubject) out.push({ name: "login", consumer: `${o.consumer}-login`, subject: o.loginSubject, table: "login_risk_events", parse: parseLoginRisk });
  return out;
}

/**
 * Start the ingest worker: pulls decision events from JetStream, validates them, batch-inserts into
 * ClickHouse and acks only after a successful insert. Invalid messages are published to the DLQ subject
 * and terminated. ClickHouse errors are retried with exponential backoff (messages stay un-acked).
 */
export async function startIngest(o: IngestOptions): Promise<IngestHandle> {
  const log = o.log ?? (() => undefined);
  const maxBackoff = o.maxBackoffMs ?? 10_000;
  await runMigrations(o.ch, o.database);
  const jsm = await o.nc.jetstreamManager();
  const js: JetStreamClient = o.nc.jetstream();
  await ensureStream(jsm, o);
  const consumers = new Map<string, Consumer>();
  for (const src of sourcesOf(o)) consumers.set(src.name, await js.consumers.get(o.stream, src.consumer));

  const registry = new Registry();
  const ingested = new Counter({ name: "ab_ingest_ingested_total", help: "Events inserted into ClickHouse", registers: [registry] });
  const invalid = new Counter({ name: "ab_ingest_invalid_total", help: "Invalid events sent to the DLQ", registers: [registry] });
  const insertErrors = new Counter({ name: "ab_ingest_insert_errors_total", help: "Failed ClickHouse insert attempts", registers: [registry] });
  const latency = new Histogram({
    name: "ab_ingest_batch_seconds", help: "ClickHouse batch insert latency",
    buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5], registers: [registry],
  });
  const batchSize = new Histogram({
    name: "ab_ingest_batch_size", help: "Rows per ClickHouse batch insert",
    buckets: [1, 5, 10, 50, 100, 250, 500, 1000, 2500, 5000, 10000], registers: [registry],
  });
  const lag = new Gauge({ name: "ab_ingest_lag", help: "Messages pending for the ingest consumer", registers: [registry] });

  let stopping = false;
  const pollLag = async () => {
    try {
      let pending = 0;
      for (const c of consumers.values()) pending += (await c.info()).num_pending;
      lag.set(pending);
    } catch {
      /* best effort */
    }
  };
  const lagTimer = setInterval(() => void pollLag(), 2000);
  lagTimer.unref();

  const toDlq = async (m: JsMsg, reason: string) => {
    const h = natsHeaders();
    h.set("x-ab-dlq-reason", reason.slice(0, 200));
    h.set("x-ab-dlq-subject", m.subject);
    try {
      await js.publish(o.dlqSubject, m.data, { headers: h });
    } catch (err) {
      log("dlq publish failed", { err: String(err) });
    }
    m.term(reason);
    invalid.inc();
  };

  /** One pull consumer -> validate -> batch insert pipeline per source (decision events, conversions, login-risk events). */
  const runSource = (src: Source) => {
    const insertOnce = async (rows: object[]): Promise<void> => {
      const end = latency.startTimer();
      batchSize.observe(rows.length);
      try {
        await o.ch.insert({ table: `${o.database}.${src.table}`, values: rows, format: "JSONEachRow" });
      } finally {
        end();
      }
    };

    /** ClickHouse errors caused by the data itself (parse / type / value errors), not by availability. */
    const isDataError = (err: unknown): boolean => {
      const code = Number((err as { code?: string }).code);
      return [6, 26, 27, 38, 41, 53, 70, 117, 321].includes(code);
    };

    /**
     * Insert with retry/backoff on availability errors. On data errors the batch is bisected so that only
     * the offending rows end up in the DLQ. Resolves to the indexes that could not be inserted because the
     * worker is stopping (to be nak'ed) and the poisoned ones.
     */
    const insert = async (rows: object[], idx: number[]): Promise<{ failed: number[]; poison: number[] }> => {
      let delay = 200;
      for (;;) {
        try {
          await insertOnce(rows);
          return { failed: [], poison: [] };
        } catch (err) {
          insertErrors.inc();
          log("clickhouse insert failed", { err: String(err).slice(0, 300), rows: rows.length });
          if (isDataError(err)) {
            if (rows.length === 1) return { failed: [], poison: idx };
            const h = rows.length >> 1;
            const a = await insert(rows.slice(0, h), idx.slice(0, h));
            const b = await insert(rows.slice(h), idx.slice(h));
            return { failed: [...a.failed, ...b.failed], poison: [...a.poison, ...b.poison] };
          }
          if (stopping) return { failed: idx, poison: [] };
          await sleep(delay);
          delay = Math.min(delay * 2, maxBackoff);
        }
      }
    };

    const handleBatch = async (msgs: JsMsg[]) => {
      const rows: object[] = [];
      const good: JsMsg[] = [];
      for (const m of msgs) {
        const r = src.parse(m.data);
        if (r.ok) {
          rows.push(r.row);
          good.push(m);
        } else {
          await toDlq(m, r.reason);
        }
      }
      if (!rows.length) return;
      const insertStart = Date.now();
      const res = await insert(rows, rows.map((_, i) => i));
      traceBatch(good, insertStart, Date.now(), src.table, new Set([...res.failed, ...res.poison]));
      const bad = new Set([...res.failed, ...res.poison]);
      for (const i of res.poison) await toDlq(good[i] as JsMsg, "clickhouse_rejected");
      for (const i of res.failed) (good[i] as JsMsg).nak(1000);
      let ok = 0;
      good.forEach((m, i) => {
        if (!bad.has(i)) {
          m.ack();
          ok++;
        }
      });
      ingested.inc(ok);
    };

    /**
     * Messages are consumed through one long-lived `consume()` iterator and flushed on size (`batchSize`) or time
     * (`flushMs`). The previous design called `fetch({expires})` in a loop: when the client-side expiry fired a
     * moment before the server stopped serving that pull request, messages the server had already delivered
     * (and counted as ack-pending) landed after the iterator was closed and were silently dropped until `ack_wait`
     * (60 s) redelivered them - under load that lost 5-15 % of a burst for a minute.
     */
    let buf: JsMsg[] = [];
    let flushChain: Promise<void> = Promise.resolve();
    const flush = (): Promise<void> => {
      if (buf.length === 0) return flushChain;
      const batch = buf;
      buf = [];
      flushChain = flushChain.then(() => handleBatch(batch)).catch((err: unknown) => {
        log("batch failed", { err: String(err) });
        for (const m of batch) m.nak(1000);
      });
      return flushChain;
    };
    const flushTimer = setInterval(() => void flush(), o.flushMs);
    flushTimer.unref();
    let messages: ConsumerMessages | undefined;

    const loop = (async () => {
      while (!stopping) {
        try {
          messages = await (consumers.get(src.name) as Consumer).consume({ max_messages: o.batchSize, expires: 30_000 });
          if (stopping) messages.stop();
          for await (const m of messages) {
            buf.push(m);
            if (buf.length >= o.batchSize) await flush();
          }
        } catch (err) {
          if (stopping) break;
          log("consume failed", { err: String(err) });
          await sleep(500);
        }
      }
      await flush();
    })();

    return {
      stop: async () => {
        clearInterval(flushTimer);
        await messages?.close();
        await loop;
      },
    };
  };
  const runners = sourcesOf(o).map(runSource);

  let server: Server | undefined;
  let metricsPort: number | undefined;
  if (o.metricsAddr) {
    const { host, port } = parseAddr(o.metricsAddr);
    server = createServer((req, res) => {
      if (req.url?.split("?")[0] !== "/metrics") {
        res.writeHead(404).end();
        return;
      }
      void registry.metrics().then((body) => {
        res.writeHead(200, { "content-type": registry.contentType }).end(body);
      });
    });
    await new Promise<void>((resolve, reject) => {
      server?.once("error", reject);
      server?.listen(port, host, resolve);
    });
    const a = server.address();
    metricsPort = typeof a === "object" && a ? a.port : port;
  }
  void pollLag();

  return {
    registry,
    metricsPort,
    stop: async () => {
      stopping = true;
      clearInterval(lagTimer);
      await Promise.all(runners.map((r) => r.stop()));
      await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
    },
  };
}
