"use client";

import { useState } from "react";
import { ModelActivateDialog } from "@/components/ModelActivateDialog";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, ErrorState, PageHeader, Skeleton } from "@/components/ui";
import { api, errorMessage, unwrap } from "@/lib/api";
import { formatCount, formatDateTime, formatPercent } from "@/lib/format";
import { flattenMetrics } from "@/lib/models";
import { isPlatformAdmin, useSession } from "@/lib/session";
import type { Model, ModelShadowMetrics } from "@/lib/types";
import { useAsync } from "@/lib/useAsync";

export default function ModelsPage() {
  const me = useSession();
  const platform = isPlatformAdmin(me);
  const state = useAsync(() => (platform ? unwrap(api.GET("/models")) : Promise.resolve(null)), [platform]);
  const [activating, setActivating] = useState<Model | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!platform) {
    return (
      <>
        <PageHeader title="Models" />
        <Card>
          <EmptyState title="Platform administrators only" description="ML models are shared by the whole platform and managed by platform administrators." />
        </Card>
      </>
    );
  }

  async function activate(version: string, mode: "shadow" | "active", activeOrgs: string[] | undefined) {
    await unwrap(api.POST("/models/{version}/activate", { params: { path: { version } }, body: { mode, ...(activeOrgs ? { activeOrgs } : {}) } }));
    setActivating(null);
    setNotice(`${version} is now ${mode === "active" ? "active" : "running in shadow"}.`);
    state.reload();
  }

  const items = state.data ?? [];
  return (
    <>
      <PageHeader
        title="Models"
        description="Machine-learning models of the scoring engine. A model runs in shadow (scored and logged, never applied) or active (its log-odds adjustment is added to the score). Models are global to the platform."
      />
      {notice && (
        <div className="mb-4" role="status">
          <Alert tone="info">{notice}</Alert>
        </div>
      )}
      {state.error && !state.data ? (
        <Card>
          <ErrorState message={state.error} onRetry={state.reload} />
        </Card>
      ) : state.loading && !state.data ? (
        <div className="space-y-4" aria-busy="true">
          <Skeleton className="h-40 w-full" />
          <Skeleton className="h-40 w-full" />
        </div>
      ) : items.length === 0 ? (
        <Card>
          <EmptyState title="No models" description="Train a model with ml/ and place it in the model directory (AB_MODEL_DIR). Versions with a readable meta.json appear here." />
        </Card>
      ) : (
        <div className="space-y-4">
          {items.map((m) => (
            <ModelCard key={m.version} model={m} onActivate={() => setActivating(m)} />
          ))}
        </div>
      )}
      <ModelActivateDialog model={activating} onClose={() => setActivating(null)} onActivate={activate} />
    </>
  );
}

function ModelCard({ model: m, onActivate }: { model: Model; onActivate: () => void }) {
  const [shadow, setShadow] = useState<ModelShadowMetrics | null>(null);
  const [shadowError, setShadowError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const metrics = flattenMetrics(m.metrics ?? undefined);

  async function loadShadow() {
    setLoading(true);
    setShadowError(null);
    try {
      setShadow(await unwrap(api.GET("/models/{version}/shadow-metrics", { params: { path: { version: m.version } } })));
    } catch (e) {
      setShadowError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card aria-label={`Model ${m.version}`} data-testid="model-card">
      <CardHeader
        title={<span className="font-mono">{m.version}</span>}
        subtitle={`Created ${formatDateTime(m.createdAt)}`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {m.active && <Badge color={m.mode === "active" ? "var(--c-human)" : "var(--c-challenged)"}>{m.mode === "active" ? "Active" : "Shadow"}</Badge>}
            {m.deployable === false ? <Badge color="var(--c-bot)">Not deployable</Badge> : m.deployable ? <Badge color="var(--c-human)">Deployable</Badge> : null}
            {m.synthetic && <Badge>Synthetic data</Badge>}
            <Button size="sm" variant="primary" aria-label={`Activate ${m.version}`} onClick={onActivate}>
              Activate
            </Button>
          </div>
        }
      />
      <div className="grid gap-6 p-5 lg:grid-cols-2">
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Training metrics (meta.json)</h3>
          {metrics.length === 0 ? (
            <p className="text-sm text-muted">No metrics in meta.json.</p>
          ) : (
            <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1 text-sm" data-testid="model-metrics">
              {metrics.map((r) => (
                <div key={r.key} className="contents">
                  <dt className="truncate font-mono text-[12px] text-muted" title={r.key}>
                    {r.key}
                  </dt>
                  <dd className="tnum text-right text-fg">{r.value}</dd>
                </div>
              ))}
            </dl>
          )}
          {m.active && (
            <p className="mt-3 text-xs text-muted" data-testid="active-orgs">
              {m.mode === "active" ? (m.activeOrgs.length === 0 ? "Active for every organisation." : `Active for: ${m.activeOrgs.join(", ")}. Other organisations run it in shadow.`) : "Running in shadow for every organisation."}
            </p>
          )}
        </div>
        <div>
          <div className="mb-2 flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">Shadow metrics (last 7 days)</h3>
            <Button size="sm" disabled={loading} onClick={loadShadow} aria-label={`Load shadow metrics for ${m.version}`}>
              {loading ? "Loading" : shadow ? "Refresh" : "Load"}
            </Button>
          </div>
          {shadowError ? (
            <p role="alert" className="text-sm text-danger">
              {shadowError}
            </p>
          ) : !shadow ? (
            <p className="text-sm text-muted">Compare the model against the rule-only verdict on real traffic.</p>
          ) : shadow.events === 0 ? (
            <p className="text-sm text-muted">No events scored with this version yet.</p>
          ) : (
            <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1 text-sm" data-testid="shadow-metrics">
              <dt className="text-muted">Events</dt>
              <dd className="tnum text-right">{formatCount(shadow.events)}</dd>
              <dt className="text-muted">Agreement with rules</dt>
              <dd className="tnum text-right">{formatPercent(shadow.agreementRate)}</dd>
              <dt className="text-muted">Mean |log-odds|</dt>
              <dd className="tnum text-right">{shadow.meanAbsLogOdds.toFixed(2)}</dd>
              <dt className="text-muted">Flips to bot / to human</dt>
              <dd className="tnum text-right">
                {formatCount(shadow.flipsToBot)} / {formatCount(shadow.flipsToHuman)}
              </dd>
              {shadow.agreementWithFinal && (
                <>
                  <dt className="text-muted">Agrees with final verdict</dt>
                  <dd className="tnum text-right">
                    model {formatPercent(shadow.agreementWithFinal.model ?? 0)} / rules {formatPercent(shadow.agreementWithFinal.rule ?? 0)}
                  </dd>
                </>
              )}
              {shadow.byMode?.balanced?.humanFpRate && (
                <>
                  <dt className="text-muted">Human false positives (balanced)</dt>
                  <dd className="tnum text-right">
                    model {formatPercent(shadow.byMode.balanced.humanFpRate.model)} / rules {formatPercent(shadow.byMode.balanced.humanFpRate.rule)}
                  </dd>
                </>
              )}
              {shadow.byMode?.balanced?.botRecall && (
                <>
                  <dt className="text-muted">Bot recall (balanced)</dt>
                  <dd className="tnum text-right">
                    model {formatPercent(shadow.byMode.balanced.botRecall.model)} / rules {formatPercent(shadow.byMode.balanced.botRecall.rule)}
                  </dd>
                </>
              )}
              {shadow.labelled && (
                <>
                  <dt className="text-muted">Labelled accuracy</dt>
                  <dd className="tnum text-right">
                    model {formatPercent(shadow.labelled.modelAccuracy ?? 0)} / rules {formatPercent(shadow.labelled.ruleAccuracy ?? 0)}
                  </dd>
                </>
              )}
            </dl>
          )}
        </div>
      </div>
    </Card>
  );
}
