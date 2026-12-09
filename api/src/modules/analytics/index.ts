import type { FastifyPluginAsync } from "fastify";
import { Readable } from "node:stream";
import {
  botConversionsQuery, breakdownQuery, clickQualityQuery, conversionsByVerdictQuery, decodeCursor, encodeCursor,
  exportQuery, factsQuery, gapFill, overviewQuery, finalsQuery, phaseEventsQuery, signalsQuery, timeseriesQuery, unresolvedQuery,
  type Scope,
} from "../../clickhouse/queries.js";
import { decisionPage } from "../../clickhouse/decision-log.js";
import { useServices } from "../../clickhouse/services.js";
import { runMigrations } from "../../clickhouse/migrate.js";
import {
  breakdownQuerySchema, conversionsQuerySchema, decisionsQuerySchema, exportQuerySchema, labelCreateSchema, overviewQuerySchema, signalsQuerySchema,
  timeseriesQuerySchema,
} from "./params.js";
import { createLabel } from "./labels.js";
import { finalAction, finalCategory, mergeDecision, type PhaseRow, type RequestRow } from "./log.js";
import { rfc3339 } from "./export.js";
import { csvHeader, csvRow } from "./export.js";

const num = (v: unknown): number => Number(v ?? 0);
const SETTINGS = { output_format_json_quote_64bit_integers: 0 as const };

const plugin: FastifyPluginAsync = async (app) => {
  const { ch } = useServices(app);
  const db = app.config.AB_CLICKHOUSE_DB;

  let migrated: Promise<unknown> | undefined;
  /** Apply migrations once, lazily, so app startup never needs ClickHouse. */
  const ready = (): Promise<unknown> => {
    migrated ??= runMigrations(ch, db).catch((err: unknown) => {
      migrated = undefined;
      throw err;
    });
    return migrated;
  };

  const scope = (orgId: string, q: { from: Date; to: Date; linkId?: string | undefined }): Scope => ({
    db, orgId, from: q.from, to: q.to, ...(q.linkId !== undefined ? { linkId: q.linkId } : {}),
  });

  async function rows<T>(q: { sql: string; params: Record<string, string | number | string[]> }): Promise<T[]> {
    await ready();
    const rs = await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow", clickhouse_settings: SETTINGS });
    return rs.json<T>();
  }

  app.get("/analytics/overview", { preHandler: app.authenticate }, async (req) => {
    const q = overviewQuerySchema.parse(req.query);
    const sc = scope(req.auth.orgId, q);
    const [data, unres, quality] = await Promise.all([
      rows<Record<string, unknown>>(overviewQuery(sc)),
      rows<{ n: number }>(unresolvedQuery(sc)),
      rows<Record<string, unknown>>(clickQualityQuery(sc)),
    ]);
    const totals = {
      clicks: 0, human: 0, bots: 0, challenged: 0, challengedPassed: 0, whitelisted: 0, verifiedAgents: 0,
      unresolved: num(unres[0]?.n), sensorChecked: 0,
      challengeServed: 0, challengePassed: 0, challengePassRate: 0, honeypotHits: 0, canaryHits: 0,
      clickQuality: null as null | { beacons: number; mean: number; p50: number; p90: number; buckets: { from: number; to: number | null; count: number }[] },
    };
    const botsByCategory: Record<string, number> = {};
    for (const r of data) {
      totals.clicks += num(r.clicks);
      totals.human += num(r.human);
      totals.bots += num(r.bots);
      totals.challenged += num(r.challenged);
      totals.challengedPassed += num(r.challenged_passed);
      totals.whitelisted += num(r.whitelisted);
      totals.verifiedAgents += num(r.verified_agents);
      totals.sensorChecked += num(r.sensor_checked);
      totals.challengeServed += num(r.pow_served);
      totals.challengePassed += num(r.challenge_passed);
      totals.honeypotHits += num(r.honeypot_hits);
      totals.canaryHits += num(r.canary_hits);
      const bots = num(r.bots);
      if (bots > 0) {
        const key = typeof r.category === "string" && r.category ? r.category : "unknown";
        botsByCategory[key] = (botsByCategory[key] ?? 0) + bots;
      }
    }
    // challengePassRate = challenge-phase passes / requests that were served a PoW page (abandoned pages count against it); 0 without pages.
    totals.challengePassRate = totals.challengeServed > 0 ? Math.min(1, totals.challengePassed / totals.challengeServed) : 0;
    const qr = quality[0];
    if (qr && num(qr.n) > 0) {
      const r2 = (v: unknown) => Math.round(num(v) * 100) / 100;
      totals.clickQuality = {
        beacons: num(qr.n), mean: r2(qr.mean), p50: r2(qr.p50), p90: r2(qr.p90),
        buckets: [0, 1, 2, 3, 4].map((i) => ({ from: i * 20, to: i === 4 ? null : (i + 1) * 20, count: num(qr[`b${i}`]) })),
      };
    }
    return {
      from: q.from.toISOString(),
      to: q.to.toISOString(),
      totals,
      botsByCategory,
      humanRate: totals.clicks > 0 ? Math.min(1, totals.human / totals.clicks) : 0,
    };
  });

  app.get("/analytics/timeseries", { preHandler: app.authenticate }, async (req) => {
    const q = timeseriesQuerySchema.parse(req.query);
    const data = await rows<Record<string, unknown>>(timeseriesQuery(scope(req.auth.orgId, q), q.interval));
    const points = data.map((r) => ({
      t: num(r.t), total: num(r.total), human: num(r.human), bot: num(r.bot), challenged: num(r.challenged),
      challengedPassed: num(r.challenged_passed),
    }));
    const filled = gapFill(points, q.from, q.to, q.interval, (t) => ({ t, total: 0, human: 0, bot: 0, challenged: 0, challengedPassed: 0 }));
    return { items: filled.map((p) => ({ ...p, t: new Date(p.t * 1000).toISOString() })) };
  });

  app.get("/analytics/breakdown", { preHandler: app.authenticate }, async (req) => {
    const q = breakdownQuerySchema.parse(req.query);
    const data = await rows<Record<string, unknown>>(breakdownQuery(scope(req.auth.orgId, q), q.dimension));
    return {
      items: data.map((r) => ({ key: String(r.key ?? ""), total: num(r.total), human: num(r.human), bot: num(r.bot) })),
    };
  });

  app.get("/analytics/decisions", { preHandler: app.authenticate }, async (req, reply) => {
    const q = decisionsQuerySchema.parse(req.query);
    let cursor: { ts: string; id: string } | undefined;
    if (q.cursor !== undefined) {
      cursor = decodeCursor(q.cursor);
      if (!cursor) return reply.badRequest("invalid cursor");
    }
    const scopeBase = { db, orgId: req.auth.orgId, ...(q.linkId !== undefined ? { linkId: q.linkId } : {}), ...(q.from ? { from: q.from } : {}), ...(q.to ? { to: q.to } : {}) };
    const filtered = q.action !== undefined || q.category !== undefined;
    // Filters match the final verdict, which is only known after the sensor-phase event is merged: scan request-phase
    // pages (bounded) and filter in memory. A page shorter than `limit` with a nextCursor means "continue".
    const chunk = filtered ? 500 : q.limit;
    const maxChunks = filtered ? 40 : 1;
    const matched: { item: Record<string, unknown>; ts: string; id: string }[] = [];
    let exhausted = false;
    let scanned: { ts: string; id: string } | undefined; // last request-phase row looked at
    for (let i = 0; i < maxChunks && matched.length <= q.limit && !exhausted; i++) {
      const data = (await decisionPage((qq) => rows<Record<string, unknown>>(qq), scopeBase, { limit: chunk, ...(cursor ? { cursor } : {}) })) as unknown as RequestRow[];
      const page = data.slice(0, chunk);
      const later = new Map<string, PhaseRow[]>();
      if (page.length > 0) {
        const sq = phaseEventsQuery(
          scopeBase, [...new Set(page.map((r) => r.request_id))], (page[page.length - 1] as RequestRow).ts_s, (page[0] as RequestRow).ts_s,
        );
        for (const pr of await rows<PhaseRow>(sq)) {
          const l = later.get(pr.request_id);
          if (l) l.push(pr);
          else later.set(pr.request_id, [pr]);
        }
      }
      for (const r of page) {
        scanned = { ts: r.ts_s, id: r.event_id };
        const lr = later.get(r.request_id) ?? [];
        if (q.action !== undefined && finalAction(r, lr) !== q.action) continue;
        if (q.category !== undefined && finalCategory(r, lr) !== q.category) continue;
        matched.push({ item: mergeDecision(r, lr), ts: r.ts_s, id: r.event_id });
        if (matched.length > q.limit) break;
      }
      exhausted = data.length <= chunk;
      if (scanned) cursor = scanned;
    }
    const out = matched.slice(0, q.limit);
    const lastOut = out[out.length - 1];
    let nextCursor: string | null = null;
    if (matched.length > q.limit && lastOut) nextCursor = encodeCursor(lastOut.ts, lastOut.id);
    else if (!exhausted && scanned) nextCursor = encodeCursor(scanned.ts, scanned.id);
    return { items: out.map((m) => m.item), nextCursor };
  });

  app.get("/analytics/signals", { preHandler: app.authenticate }, async (req) => {
    const q = signalsQuerySchema.parse(req.query);
    const sc = scope(req.auth.orgId, q);
    const [data, fin] = await Promise.all([
      rows<Record<string, unknown>>(signalsQuery(sc)),
      rows<{ total: number }>(finalsQuery(sc)),
    ]);
    const total = num(fin[0]?.total);
    const by = new Map<string, { layer: number; hits: number; points: number; byAction: Record<string, number>; byPhase: Record<string, number> }>();
    for (const r of data) {
      const id = String(r.signal_id);
      const e = by.get(id) ?? { layer: num(r.layer), hits: 0, points: 0, byAction: {}, byPhase: {} };
      const h = num(r.hits);
      e.hits += h;
      e.points += num(r.points_sum);
      e.byAction[String(r.action)] = (e.byAction[String(r.action)] ?? 0) + h;
      e.byPhase[String(r.phase)] = (e.byPhase[String(r.phase)] ?? 0) + h;
      by.set(id, e);
    }
    return [...by.entries()]
      .map(([signalId, e]) => ({
        signalId, layer: e.layer, hits: e.hits,
        hitRate: total > 0 ? Math.min(1, e.hits / total) : 0,
        avgPoints: Math.round((e.points / e.hits) * 1e4) / 1e4,
        byAction: e.byAction, byPhase: e.byPhase,
      }))
      .sort((x, y) => y.hits - x.hits || (x.signalId < y.signalId ? -1 : 1));
  });

  app.get("/analytics/conversions", { preHandler: app.authenticate }, async (req) => {
    const q = conversionsQuerySchema.parse(req.query);
    const sc = scope(req.auth.orgId, q);
    const facts = factsQuery(sc, ["link_id"], ["clicks", "human", "bots"], "hour");
    const [clicks, unres, conv, bots] = await Promise.all([
      rows<Record<string, unknown>>({
        params: facts.params,
        sql: `SELECT link_id, sum(clicks) AS clicks, sum(human) AS human, sum(bots) AS bots FROM (${facts.sql}) GROUP BY link_id`,
      }),
      rows<{ n: number }>(unresolvedQuery(sc)),
      rows<Record<string, unknown>>(conversionsByVerdictQuery(sc)),
      rows<Record<string, unknown>>(botConversionsQuery(sc, 100)),
    ]);
    const verdicts = ["human", "bot", "unresolved"] as const;
    const agg = Object.fromEntries(verdicts.map((v) => [v, { clicks: 0, conversions: 0, requests: 0, value: 0 }]));
    const byLink = new Map<string, { clicks: number; conversions: number; value: number; botConversions: number }>();
    const link = (id: string) => {
      let e = byLink.get(id);
      if (!e) byLink.set(id, (e = { clicks: 0, conversions: 0, value: 0, botConversions: 0 }));
      return e;
    };
    let totalClicks = 0;
    for (const r of clicks) {
      const c = num(r.clicks);
      totalClicks += c;
      link(String(r.link_id)).clicks += c;
      (agg.human as { clicks: number }).clicks += num(r.human);
      (agg.bot as { clicks: number }).clicks += num(r.bots);
    }
    (agg.unresolved as { clicks: number }).clicks = num(unres[0]?.n);
    let conversions = 0, value = 0, botConversions = 0;
    for (const r of conv) {
      const n = num(r.conversions), v = num(r.value), verdict = String(r.verdict);
      conversions += n;
      value += v;
      const l = link(String(r.link_id));
      l.conversions += n;
      l.value += v;
      if (verdict === "bot") {
        botConversions += n;
        l.botConversions += n;
      }
      const a = agg[verdict];
      if (a) {
        a.conversions += n;
        a.requests += num(r.requests);
        a.value += v;
      }
    }
    const round = (x: number) => Math.round(x * 1e6) / 1e6;
    return {
      from: q.from.toISOString(),
      to: q.to.toISOString(),
      totals: { clicks: totalClicks, conversions, value: round(value), botConversions },
      byVerdict: verdicts.map((verdict) => {
        const a = agg[verdict] as { clicks: number; conversions: number; requests: number; value: number };
        return {
          verdict, clicks: a.clicks, conversions: a.conversions,
          conversionRate: a.clicks > 0 ? Math.min(1, a.requests / a.clicks) : 0, value: round(a.value),
        };
      }),
      byLink: [...byLink.entries()]
        .map(([linkId, e]) => ({ linkId, ...e, value: round(e.value) }))
        .sort((x, y) => y.conversions - x.conversions || (x.linkId < y.linkId ? -1 : 1)),
      botConversionList: bots.map((r) => ({
        requestId: String(r.request_id), linkId: String(r.link_id), conversionId: String(r.conversion_id), value: num(r.value),
        currency: String(r.currency ?? ""), ts: rfc3339(String(r.ts_s)), source: String(r.source),
      })),
    };
  });

  app.post("/analytics/labels", { preHandler: [app.authenticate, app.requireRole("member")] }, async (req, reply) => {
    const body = labelCreateSchema.parse(req.body);
    await ready();
    const out = await createLabel({ ch, db, ctx: app.ctx, env: app.config.AB_ENV }, { ...req.auth, ...(req.apiKey ? { scopes: req.apiKey.scopes } : {}) }, body);
    return reply.code(201).send(out);
  });

  app.get("/analytics/export", { preHandler: app.authenticate }, async (req, reply) => {
    const q = exportQuerySchema.parse(req.query);
    await ready();
    const query = exportQuery(scope(req.auth.orgId, q), app.config.AB_EXPORT_MAX_ROWS);
    const rs = await ch.query({
      query: query.sql, query_params: query.params, format: "JSONEachRow", clickhouse_settings: SETTINGS,
    });
    const src = rs.stream<Record<string, unknown> & { ts_s: string }>();
    const stamp = `${q.from.toISOString().slice(0, 10)}_${q.to.toISOString().slice(0, 10)}`;

    async function* gen(): AsyncGenerator<string> {
      try {
        if (q.format === "csv") yield csvHeader();
        else yield "[";
        let first = true;
        for await (const chunk of src) {
          for (const r of chunk) {
            const { ts_s, ...rest } = r.json();
            const row = { ts: rfc3339(ts_s), ...rest };
            if (q.format === "csv") yield csvRow(row);
            else {
              yield `${first ? "" : ","}${JSON.stringify(row)}`;
              first = false;
            }
          }
        }
        if (q.format === "json") yield "]";
      } finally {
        src.destroy();
      }
    }

    return reply
      .header("content-type", q.format === "csv" ? "text/csv; charset=utf-8" : "application/json; charset=utf-8")
      .header("content-disposition", `attachment; filename="decisions_${stamp}.${q.format}"`)
      .header("cache-control", "no-store")
      .send(Readable.from(gen()));
  });
};

export default plugin;
