import { formatDateTime, formatPoints, formatRisk, titleCase } from "@/lib/format";
import { LAYER_INFO, groupByLayer, layerTitle, layerTotals, signalLabel } from "@/lib/signals";
import { actionColor, actionLabel, categoryLabel } from "@/lib/palette";
import type { DecisionLogEntry, DecisionSignal, SignalDef } from "@/lib/types";
import { ActionBadge } from "./ActionBadge";
import { LabelControl } from "./LabelControl";
import { Badge } from "./ui";

const NO_CATALOG: ReadonlyMap<string, SignalDef> = new Map();

/** Largest absolute points among the given signals, used to scale the bars. */
function scaleMax(signals: DecisionSignal[]): number {
  return Math.max(1, ...signals.map((s) => Math.abs(s.points)));
}

function SignedBar({ points, max }: { points: number; max: number }) {
  const w = Math.min(50, (Math.abs(points) / max) * 50);
  const positive = points > 0;
  return (
    <div className="relative h-2 rounded-full bg-surface2" aria-hidden>
      <span className="absolute inset-y-[-2px] left-1/2 w-px bg-linestrong" />
      <span
        className="absolute h-full rounded-full"
        style={{
          width: `${w}%`,
          [positive ? "left" : "right"]: "50%",
          background: positive ? "var(--c-bot)" : "var(--c-human)",
        }}
      />
    </div>
  );
}

/** Shortened device hash: first 8 and last 4 characters. */
export function shortHash(h: string): string {
  return h.length > 14 ? `${h.slice(0, 8)}…${h.slice(-4)}` : h;
}

/** True when the entry carries a sensor-phase verdict (merged by the decision log or folded from the live feed). */
export function hasSensorPhase(e: DecisionLogEntry): boolean {
  return e.sensor_event_id !== undefined || e.phase === "sensor" || e.request_signals !== undefined;
}

function vetoOf(def: SignalDef | undefined): string | null {
  if (!def || def.veto === "none") return null;
  return def.veto === "bot" ? "Veto: bot" : "Veto: allow";
}

/** True for the ML model contribution, which is shown on its own and not as a layer. */
const isModelSignal = (s: DecisionSignal) => s.id.startsWith("ml.");

/** True when the entry carries a challenge-phase verdict (PoW / puzzle verification ran). */
export function hasChallengePhase(e: DecisionLogEntry): boolean {
  return e.challenge_event_id !== undefined || e.challenge_signals !== undefined || e.phase === "challenge" || (e.pow_ms ?? 0) > 0 || (e.phases ?? []).some((p) => p.phase === "challenge");
}

type ExtraFields = { pow_bits?: number; pow_alg?: string; puzzle_status?: string; puzzle_ms?: number };

/** Outcome of the proof of work / puzzle, derived from the challenge-phase signals. */
export function challengeResult(e: DecisionLogEntry): { pow: "solved" | "failed" | "unknown"; tooFast: boolean; puzzle: "solved" | "failed" | "not shown" } {
  const all = new Set((e.challenge_signals ?? e.signals).map((s) => s.id));
  const pow = all.has("l7.pow.failed") ? "failed" : all.has("l7.pow.solved") ? "solved" : "unknown";
  const puzzle = all.has("l7.puzzle.failed") ? "failed" : all.has("l7.puzzle.solved") ? "solved" : "not shown";
  return { pow, tooFast: all.has("l7.pow.too_fast"), puzzle };
}

/** Action and risk of one phase from the merged `phases` list, falling back to the entry's final verdict. */
function phaseVerdict(e: DecisionLogEntry, phase: "request" | "sensor" | "challenge"): { action: DecisionLogEntry["action"]; risk: number } | null {
  const ph = (e.phases ?? []).filter((p) => p.phase === phase && p.event_type !== "honeypot" && p.event_type !== "behavior");
  const last = ph[ph.length - 1];
  if (last) return { action: last.action, risk: last.risk };
  if (phase === "request" && e.request_action !== undefined) return { action: e.request_action, risk: e.request_risk ?? e.risk };
  if (e.phase === phase) return { action: e.action, risk: e.risk };
  return null;
}

/** Contribution of the ML model: value, whether it was applied, and the version. null without a model. */
export function modelContribution(e: DecisionLogEntry): { value: number; applied: boolean; version: string } | null {
  const sig = e.signals.find(isModelSignal);
  const value = sig ? sig.points : (e.model_log_odds ?? 0);
  if (!e.model_version && value === 0) return null;
  const applied = e.model_applied === true || e.model_applied === 1;
  return { value, applied, version: e.model_version ?? "" };
}

function LayerGroups({ signals, catalog, testPrefix }: { signals: DecisionSignal[]; catalog: ReadonlyMap<string, SignalDef>; testPrefix: string }) {
  const layered = signals.filter((s) => !isModelSignal(s));
  const groups = groupByLayer(layered);
  const max = scaleMax(layered);
  if (groups.length === 0) return <p className="text-sm text-muted">No signal contributed in this phase.</p>;
  return (
    <div className="space-y-4">
      {groups.map((g) => (
        <section key={g.layer} aria-label={layerTitle(g.layer)} data-testid={`${testPrefix}-layer-${g.layer}`}>
          <div className="mb-1.5 flex items-baseline justify-between gap-3 border-b border-line pb-1">
            <div className="min-w-0">
              <h4 className="text-[13px] font-semibold text-fg">{layerTitle(g.layer)}</h4>
              <p className="text-xs text-muted">{LAYER_INFO[g.layer]?.description}</p>
            </div>
            <span className="tnum shrink-0 text-sm font-medium text-fg2" data-testid="group-total">
              {formatPoints(g.points)}
            </span>
          </div>
          <ul className="space-y-2.5">
            {g.signals.map((s) => {
              const veto = s.score > 0 ? vetoOf(catalog.get(s.id)) : null;
              return (
                <li key={s.id} className="grid grid-cols-[minmax(0,18rem)_1fr_4rem] items-center gap-3 text-sm">
                  <span className="min-w-0">
                    <span className="block truncate text-fg" title={catalog.get(s.id)?.description}>
                      {signalLabel(s.id)}
                      {veto && (
                        <span className="ml-2 align-middle">
                          <Badge color="var(--c-bot)">{veto}</Badge>
                        </span>
                      )}
                    </span>
                    <span className="block truncate font-mono text-[11px] text-muted">{s.id}</span>
                  </span>
                  <SignedBar points={s.points} max={max} />
                  <span className="tnum text-right font-medium" style={{ color: s.points > 0 ? "var(--c-bot)" : "var(--c-human)" }} data-testid="signal-points">
                    {formatPoints(s.points)}
                  </span>
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </div>
  );
}

function Phase({ title, testId, verdict, children }: { title: string; testId: string; verdict?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section aria-label={title} data-testid={testId} className="rounded-lg border border-line bg-surface p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">{title}</h3>
        {verdict}
      </div>
      {children}
    </section>
  );
}

/** One-line timeline of every event of the request (request / sensor / challenge / beacon / honeypot). */
function Timeline({ entry }: { entry: DecisionLogEntry }) {
  const phases = entry.phases ?? [];
  if (phases.length === 0) return null;
  const t0 = new Date(phases[0]!.ts).getTime();
  return (
    <ol aria-label="Request timeline" data-testid="phase-timeline" className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg2">
      {phases.map((p, i) => (
        <li key={p.event_id} className="flex items-center gap-1.5" data-testid="timeline-item">
          {i > 0 && (
            <span aria-hidden className="text-muted">
              &rarr;
            </span>
          )}
          <Badge>
            {p.event_type === "honeypot" ? "honeypot" : p.event_type === "behavior" ? "beacon" : p.phase}
            <span className="font-normal text-muted"> {p.outcome}</span>
          </Badge>
          <span className="tnum text-muted">{i === 0 ? formatDateTime(p.ts) : `+${((new Date(p.ts).getTime() - t0) / 1000).toFixed(1)} s`}</span>
        </li>
      ))}
    </ol>
  );
}

function Verdict({ action, risk, outcome }: { action: DecisionLogEntry["action"]; risk: number; outcome?: string }) {
  return (
    <span className="flex items-center gap-2 text-sm">
      <ActionBadge action={action} outcome={outcome} />
      <span className="tnum text-muted">risk {formatRisk(risk)}</span>
    </span>
  );
}

function ModelValue({ model }: { model: { value: number; applied: boolean } }) {
  return <span data-testid="ml-model-value">{model.applied ? formatPoints(model.value) : `would have added ${formatPoints(model.value)}`}</span>;
}

/**
 * Explainability panel: the request phase (headers, network), the sensor phase (browser, device, consistency), the
 * challenge phase (proof of work / puzzle), the ML model contribution and the post-hoc beacon verdict, signals grouped
 * by layer (L1-L8), layer totals, vetoes, device hash / key id and a manual label control.
 */
export function DecisionWhy({ entry, catalog = NO_CATALOG, canLabel = true }: { entry: DecisionLogEntry; catalog?: ReadonlyMap<string, SignalDef>; canLabel?: boolean }) {
  const twoPhase = hasSensorPhase(entry);
  const challenged = hasChallengePhase(entry);
  const requestSignals = entry.request_signals ?? (twoPhase ? [] : entry.signals);
  const sensorSignals = entry.sensor_signals ?? [];
  const challengeSignals = entry.challenge_signals ?? [];
  const scored = entry.signals.filter((s) => !isModelSignal(s));
  const layers = layerTotals(scored);
  const model = modelContribution(entry);
  const total = scored.reduce((a, s) => a + s.points, 0) + (model && model.applied ? model.value : 0);
  const vetoes = entry.signals.filter((s) => s.score > 0 && vetoOf(catalog.get(s.id)));
  const req = phaseVerdict(entry, "request") ?? { action: entry.action, risk: entry.risk };
  const sen = phaseVerdict(entry, "sensor");
  const chal = phaseVerdict(entry, "challenge");
  const result = challenged ? challengeResult(entry) : null;
  const extra = entry as DecisionLogEntry & ExtraFields;
  const hp = entry.honeypot_hits ?? 0;

  return (
    <div className="grid gap-6 bg-surface2 px-5 py-5 lg:grid-cols-[1fr_18rem]" data-testid="decision-why">
      <div className="space-y-4">
        <Timeline entry={entry} />
        <Phase title="Request phase" testId="phase-request" verdict={<Verdict action={req.action} risk={req.risk} outcome={entry.outcome} />}>
          <LayerGroups signals={requestSignals} catalog={catalog} testPrefix="req" />
        </Phase>

        <Phase title="Sensor phase" testId="phase-sensor" verdict={twoPhase ? <Verdict action={sen?.action ?? entry.action} risk={sen?.risk ?? entry.risk} outcome={entry.outcome} /> : undefined}>
          {twoPhase ? (
            <div className="space-y-4">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm sm:grid-cols-[auto_1fr_auto_1fr]">
                <dt className="text-muted">Sensor time</dt>
                <dd className="tnum text-fg" data-testid="sensor-ms">
                  {entry.sensor_ms !== undefined ? `${entry.sensor_ms} ms` : "n/a"}
                </dd>
                <dt className="text-muted">Device hash</dt>
                <dd className="font-mono text-fg" data-testid="device-hash" title={entry.device_hash || undefined}>
                  {entry.device_hash ? shortHash(entry.device_hash) : "n/a"}
                </dd>
                {entry.kid && (
                  <>
                    <dt className="text-muted">Device key (kid)</dt>
                    <dd className="font-mono text-fg" data-testid="kid">
                      {entry.kid}
                    </dd>
                  </>
                )}
                {entry.sensor_build && (
                  <>
                    <dt className="text-muted">Sensor build</dt>
                    <dd className="font-mono text-fg">{entry.sensor_build}</dd>
                  </>
                )}
                {entry.variant !== undefined && entry.variant >= 0 && (
                  <>
                    <dt className="text-muted">Variant</dt>
                    <dd className="tnum text-fg">{entry.variant}</dd>
                  </>
                )}
              </dl>
              <LayerGroups signals={sensorSignals} catalog={catalog} testPrefix="sen" />
            </div>
          ) : entry.outcome === "sensor" ? (
            <p className="text-sm text-muted" data-testid="sensor-missing">
              The visitor was served the sensor page but no result arrived. The request counts as unresolved: no JavaScript, abandoned, or a non-browser client.
            </p>
          ) : (
            <p className="text-sm text-muted" data-testid="sensor-missing">
              The sensor did not run for this request (it was decided in the request phase or the link has the sensor off).
            </p>
          )}
        </Phase>

        {challenged && result && (
          <Phase title="Challenge phase" testId="phase-challenge" verdict={chal ? <Verdict action={chal.action} risk={chal.risk} outcome={entry.outcome} /> : undefined}>
            <div className="space-y-4">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm sm:grid-cols-[auto_1fr_auto_1fr]" data-testid="challenge-details">
                <dt className="text-muted">Proof of work</dt>
                <dd className="text-fg" data-testid="pow-result">
                  {result.pow === "solved" ? "Solved" : result.pow === "failed" ? "Failed" : "No result"}
                  {result.tooFast && (
                    <span className="ml-2 align-middle">
                      <Badge color="var(--c-challenged)">Solved implausibly fast</Badge>
                    </span>
                  )}
                </dd>
                <dt className="text-muted">Elapsed (server)</dt>
                <dd className="tnum text-fg" data-testid="pow-ms">
                  {entry.pow_ms ? `${entry.pow_ms} ms` : "n/a"}
                </dd>
                <dt className="text-muted">Difficulty</dt>
                <dd className="tnum text-fg" data-testid="pow-bits">
                  {extra.pow_bits !== undefined ? `${extra.pow_bits} bits${extra.pow_alg ? ` (${extra.pow_alg})` : ""}` : "n/a"}
                </dd>
                <dt className="text-muted">Puzzle</dt>
                <dd className="text-fg" data-testid="puzzle-result">
                  {titleCase(result.puzzle)}
                </dd>
              </dl>
              <LayerGroups signals={challengeSignals} catalog={catalog} testPrefix="chal" />
            </div>
          </Phase>
        )}

        {entry.beacon && (
          <Phase title="Landing-page beacon (post-hoc)" testId="phase-beacon" verdict={<span className="tnum text-sm text-muted">behaviour score {formatRisk(entry.beacon.risk)}</span>}>
            <p className="mb-3 text-xs text-muted">Measured on the landing page after the redirect. It updates device history and click quality but never changes the verdict above.</p>
            <LayerGroups signals={entry.beacon.signals} catalog={catalog} testPrefix="bea" />
          </Phase>
        )}

        {hp > 0 && (
          <p className="rounded-md bg-warnsoft px-3 py-2 text-xs text-warnfg" data-testid="honeypot-note">
            {hp === 1 ? "A honeypot link was followed" : `${hp} honeypot links were followed`} during this request. Humans never see these links.
          </p>
        )}

        {entry.degraded && entry.degraded.length > 0 && (
          <p className="rounded-md bg-warnsoft px-3 py-2 text-xs text-warnfg">Degraded collectors (fail-safe applied): {entry.degraded.join(", ")}</p>
        )}
      </div>

      <div className="space-y-5">
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Layer totals</h3>
          {layers.length === 0 && !model ? (
            <p className="text-sm text-muted">None</p>
          ) : (
            <ul className="space-y-1.5">
              {layers.map((l) => (
                <li key={l.layer} className="flex items-center justify-between text-sm text-fg2">
                  <span>
                    L{l.layer} {l.name}
                  </span>
                  <span className="tnum font-medium text-fg" data-testid="layer-total">
                    {formatPoints(l.points)}
                  </span>
                </li>
              ))}
              {model && (
                <li className="flex items-center justify-between gap-2 text-sm text-fg2" data-testid="ml-model">
                  <span title={model.version ? `Model ${model.version}` : undefined}>{model.applied ? "ml.model" : "ml.model (shadow)"}</span>
                  <span className="tnum text-right font-medium text-fg">
                    <ModelValue model={model} />
                  </span>
                </li>
              )}
              <li className="flex items-center justify-between border-t border-linestrong pt-1.5 text-sm font-medium text-fg">
                <span>Total log-odds</span>
                <span className="tnum">{formatPoints(total)}</span>
              </li>
            </ul>
          )}
          {model && !model.applied && <p className="mt-2 text-xs text-muted">The model ran in shadow: its score was logged and not added to the total.</p>}
          {model?.version && <p className="mt-1 break-all font-mono text-[11px] text-muted">{model.version}</p>}
        </div>
        <dl className="grid grid-cols-2 gap-y-2 text-sm">
          <dt className="text-muted">Final risk</dt>
          <dd className="tnum text-right font-semibold text-fg" data-testid="why-risk">
            {formatRisk(entry.risk)} / 100
          </dd>
          <dt className="text-muted">Final action</dt>
          <dd className="text-right font-semibold" style={{ color: actionColor(entry.action) }} data-testid="why-action">
            {actionLabel(entry.action)}
          </dd>
          <dt className="text-muted">Category</dt>
          <dd className="text-right text-fg">{categoryLabel(entry.category)}</dd>
          {entry.mode && (
            <>
              <dt className="text-muted">Mode</dt>
              <dd className="text-right text-fg">{entry.mode}</dd>
            </>
          )}
          <dt className="text-muted">Vetoes</dt>
          <dd className="text-right text-fg" data-testid="why-vetoes">
            {vetoes.length === 0 ? "None" : vetoes.map((s) => signalLabel(s.id)).join(", ")}
          </dd>
        </dl>
        <LabelControl requestId={entry.request_id} canLabel={canLabel} />
      </div>
    </div>
  );
}
