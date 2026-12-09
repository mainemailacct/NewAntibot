"use client";

import { Fragment, useCallback, useEffect, useState } from "react";
import { AlertChannelForm } from "@/components/AlertChannelForm";
import { AlertRuleForm } from "@/components/AlertRuleForm";
import { CopyButton } from "@/components/CopyButton";
import { Alert, Badge, Button, Card, CardHeader, Dialog, EmptyState, ErrorState, PageHeader, Select, Skeleton, Table, td, th } from "@/components/ui";
import { emptyChannel, emptyRule, formatSeconds, ruleFromApi, ruleInfo, thresholdSummary, toChannelCreate, toThreshold, type ChannelFormValues, type RuleFormValues } from "@/lib/alerts";
import { api, errorMessage, unwrap } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { isAdmin, useSession } from "@/lib/session";
import type { AlertChannel, AlertDelivery, AlertEvent, AlertRule } from "@/lib/types";
import { useAsync } from "@/lib/useAsync";

export default function AlertsPage() {
  const { role } = useSession();
  const canEdit = isAdmin(role);
  const rules = useAsync(() => unwrap(api.GET("/alerts/rules", { params: { query: { limit: 200 } } })), []);
  const channels = useAsync(() => unwrap(api.GET("/alerts/channels", { params: { query: { limit: 200 } } })), []);
  const links = useAsync(() => unwrap(api.GET("/links", { params: { query: { limit: 200 } } })), []);
  const [actionError, setActionError] = useState<string | null>(null);
  const [historyTick, setHistoryTick] = useState(0);

  const channelItems = channels.data?.items ?? [];
  const linkOptions = (links.data?.items ?? []).map((l) => ({ id: l.id, label: l.title || `/${l.slug}` }));

  return (
    <>
      <PageHeader title="Alerts" description="Get notified when traffic looks wrong: bot spikes, honeypot or canary hits, failing challenges, credential stuffing, bot conversions." />
      {!canEdit && (
        <div className="mb-4">
          <Alert tone="info">You have read-only access. Owners and admins can change rules and channels.</Alert>
        </div>
      )}
      {actionError && (
        <div className="mb-4">
          <Alert>{actionError}</Alert>
        </div>
      )}
      <div className="space-y-6">
        <RulesCard state={rules} channels={channelItems} links={linkOptions} canEdit={canEdit} onError={setActionError} />
        <ChannelsCard state={channels} canEdit={canEdit} onError={setActionError} onTested={() => setHistoryTick((t) => t + 1)} />
        <HistoryCard rules={rules.data?.items ?? []} tick={historyTick} />
      </div>
    </>
  );
}

type ListState<T> = { data: { items: T[] } | undefined; error: string | null; loading: boolean; reload: () => void };

// ---------------- rules ----------------

function RulesCard({ state, channels, links, canEdit, onError }: { state: ListState<AlertRule>; channels: AlertChannel[]; links: { id: string; label: string }[]; canEdit: boolean; onError: (m: string | null) => void }) {
  const [editing, setEditing] = useState<AlertRule | "new" | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const items = state.data?.items ?? [];
  const channelName = (id: string) => channels.find((c) => c.id === id)?.name ?? id;

  async function save(v: RuleFormValues) {
    const common = {
      name: v.name.trim(),
      threshold: toThreshold(v),
      windowSeconds: Number(v.windowSeconds),
      cooldownSeconds: Number(v.cooldownSeconds),
      enabled: v.enabled,
      channelIds: v.channelIds,
      linkId: v.linkId || null,
    };
    if (editing === "new") await unwrap(api.POST("/alerts/rules", { body: { ...common, type: v.type } }));
    else if (editing) await unwrap(api.PATCH("/alerts/rules/{id}", { params: { path: { id: editing.id } }, body: common }));
    setEditing(null);
    state.reload();
  }
  async function toggle(r: AlertRule) {
    onError(null);
    try {
      await unwrap(api.PATCH("/alerts/rules/{id}", { params: { path: { id: r.id } }, body: { enabled: !r.enabled } }));
      state.reload();
    } catch (e) {
      onError(errorMessage(e));
    }
  }
  async function remove(id: string) {
    onError(null);
    try {
      await unwrap(api.DELETE("/alerts/rules/{id}", { params: { path: { id } } }));
      setDeleting(null);
      state.reload();
    } catch (e) {
      onError(errorMessage(e));
    }
  }

  return (
    <Card aria-label="Alert rules">
      <CardHeader
        title="Rules"
        subtitle="Each rule watches one metric over a window and notifies its channels, at most once per cooldown."
        actions={
          canEdit && (
            <Button variant="primary" size="sm" onClick={() => setEditing("new")}>
              New rule
            </Button>
          )
        }
      />
      {state.error && !state.data ? (
        <ErrorState message={state.error} onRetry={state.reload} />
      ) : state.loading && !state.data ? (
        <div className="space-y-2 p-5" aria-busy="true">
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
        </div>
      ) : items.length === 0 ? (
        <EmptyState title="No alert rules" description="Create a rule to be told about bot spikes or honeypot hits." action={canEdit ? <Button variant="primary" onClick={() => setEditing("new")}>New rule</Button> : undefined} />
      ) : (
        <Table caption="Alert rules">
          <thead>
            <tr>
              <th className={th}>Rule</th>
              <th className={th}>Threshold</th>
              <th className={th}>Window / cooldown</th>
              <th className={th}>Channels</th>
              <th className={th}>Last fired</th>
              <th className={th}>Status</th>
              {canEdit && (
                <th className={th}>
                  <span className="sr-only">Actions</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.id} data-testid="rule-row">
                <td className={td}>
                  <span className="block font-medium">{r.name}</span>
                  <span className="block text-xs text-muted">{ruleInfo(r.type).label}</span>
                </td>
                <td className={`${td} text-fg2`}>{thresholdSummary(r.type, r.threshold)}</td>
                <td className={`${td} tnum text-fg2`}>
                  {formatSeconds(r.windowSeconds)} / {formatSeconds(r.cooldownSeconds)}
                </td>
                <td className={td}>
                  {r.channelIds.length === 0 ? (
                    <span className="text-muted">None</span>
                  ) : (
                    <span className="flex flex-wrap gap-1">
                      {r.channelIds.map((c) => (
                        <Badge key={c}>{channelName(c)}</Badge>
                      ))}
                    </span>
                  )}
                </td>
                <td className={`${td} tnum text-fg2`}>{r.lastFiredAt ? formatDateTime(r.lastFiredAt) : "Never"}</td>
                <td className={td}>{r.enabled ? <Badge color="var(--c-human)">Enabled</Badge> : <Badge color="var(--c-muted)">Disabled</Badge>}</td>
                {canEdit && (
                  <td className={`${td} text-right`}>
                    <span className="inline-flex flex-wrap justify-end gap-2">
                      <Button size="sm" aria-label={`${r.enabled ? "Disable" : "Enable"} ${r.name}`} onClick={() => toggle(r)}>
                        {r.enabled ? "Disable" : "Enable"}
                      </Button>
                      <Button size="sm" aria-label={`Edit ${r.name}`} onClick={() => setEditing(r)}>
                        Edit
                      </Button>
                      {deleting === r.id ? (
                        <>
                          <Button size="sm" variant="danger" aria-label={`Confirm delete ${r.name}`} onClick={() => remove(r.id)}>
                            Confirm delete
                          </Button>
                          <Button size="sm" onClick={() => setDeleting(null)}>
                            Cancel
                          </Button>
                        </>
                      ) : (
                        <Button size="sm" variant="danger" aria-label={`Delete ${r.name}`} onClick={() => setDeleting(r.id)}>
                          Delete
                        </Button>
                      )}
                    </span>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <Dialog open={editing !== null} onClose={() => setEditing(null)} title={editing === "new" ? "New alert rule" : "Edit alert rule"} wide>
        {editing !== null && (
          <AlertRuleForm
            initial={editing === "new" ? emptyRule() : ruleFromApi(editing)}
            channels={channels}
            links={links}
            editing={editing !== "new"}
            onSubmit={save}
            onCancel={() => setEditing(null)}
          />
        )}
      </Dialog>
    </Card>
  );
}

// ---------------- channels ----------------

function ChannelsCard({ state, canEdit, onError, onTested }: { state: ListState<AlertChannel>; canEdit: boolean; onError: (m: string | null) => void; onTested: () => void }) {
  const [editing, setEditing] = useState<AlertChannel | "new" | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [created, setCreated] = useState<AlertChannel | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [results, setResults] = useState<Record<string, AlertDelivery | string>>({});
  const items = state.data?.items ?? [];

  async function save(v: ChannelFormValues) {
    if (editing === "new") {
      const c = await unwrap(api.POST("/alerts/channels", { body: toChannelCreate(v) }));
      setEditing(null);
      if (c.secret) setCreated(c);
    } else if (editing) {
      const body: Record<string, unknown> = { name: v.name.trim(), enabled: v.enabled };
      if (v.type === "webhook") {
        body.url = v.url.trim();
        if (v.secret.trim()) body.secret = v.secret.trim();
      } else {
        body.chatId = v.chatId.trim();
        if (v.botToken.trim()) body.botToken = v.botToken.trim();
      }
      await unwrap(api.PATCH("/alerts/channels/{id}", { params: { path: { id: editing.id } }, body }));
      setEditing(null);
    }
    state.reload();
  }
  async function test(id: string) {
    setTesting(id);
    onError(null);
    try {
      const d = await unwrap(api.POST("/alerts/channels/{id}/test", { params: { path: { id } } }));
      setResults((r) => ({ ...r, [id]: d }));
      onTested();
    } catch (e) {
      setResults((r) => ({ ...r, [id]: errorMessage(e) }));
    } finally {
      setTesting(null);
    }
  }
  async function remove(id: string) {
    onError(null);
    try {
      await unwrap(api.DELETE("/alerts/channels/{id}", { params: { path: { id } } }));
      setDeleting(null);
      state.reload();
    } catch (e) {
      onError(errorMessage(e));
    }
  }

  const initialFor = (c: AlertChannel | "new"): ChannelFormValues =>
    c === "new" ? emptyChannel() : { type: c.type, name: c.name, enabled: c.enabled, url: c.url ?? "", secret: "", botToken: "", chatId: c.chatId ?? "" };

  return (
    <Card aria-label="Alert channels">
      <CardHeader
        title="Channels"
        subtitle="Where alerts are delivered. Signing secrets and bot tokens are stored encrypted and never shown again."
        actions={
          canEdit && (
            <Button variant="primary" size="sm" onClick={() => setEditing("new")}>
              Add channel
            </Button>
          )
        }
      />
      {state.error && !state.data ? (
        <ErrorState message={state.error} onRetry={state.reload} />
      ) : state.loading && !state.data ? (
        <div className="space-y-2 p-5" aria-busy="true">
          <Skeleton className="h-9 w-full" />
        </div>
      ) : items.length === 0 ? (
        <EmptyState title="No channels" description="Add a webhook or a Telegram chat to receive alerts." action={canEdit ? <Button variant="primary" onClick={() => setEditing("new")}>Add channel</Button> : undefined} />
      ) : (
        <Table caption="Alert channels">
          <thead>
            <tr>
              <th className={th}>Channel</th>
              <th className={th}>Target</th>
              <th className={th}>Secret</th>
              <th className={th}>Status</th>
              {canEdit && (
                <th className={th}>
                  <span className="sr-only">Actions</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {items.map((c) => {
              const res = results[c.id];
              return (
                <Fragment key={c.id}>
                  <tr data-testid="channel-row">
                    <td className={td}>
                      <span className="block font-medium">{c.name}</span>
                      <span className="block text-xs text-muted">{c.type === "webhook" ? "Webhook" : "Telegram"}</span>
                    </td>
                    <td className={`${td} max-w-[18rem] truncate font-mono text-[13px] text-fg2`}>{c.type === "webhook" ? (c.url ?? "") : `chat ${c.chatId ?? ""}`}</td>
                    <td className={`${td} text-fg2`}>{c.secretSet ? (c.type === "webhook" ? "Signing secret set" : "Bot token set") : "Not set"}</td>
                    <td className={td}>{c.enabled ? <Badge color="var(--c-human)">Enabled</Badge> : <Badge color="var(--c-muted)">Disabled</Badge>}</td>
                    {canEdit && (
                      <td className={`${td} text-right`}>
                        <span className="inline-flex flex-wrap justify-end gap-2">
                          <Button size="sm" aria-label={`Send test to ${c.name}`} disabled={testing === c.id} onClick={() => test(c.id)}>
                            {testing === c.id ? "Sending" : "Send test"}
                          </Button>
                          <Button size="sm" aria-label={`Edit ${c.name}`} onClick={() => setEditing(c)}>
                            Edit
                          </Button>
                          {deleting === c.id ? (
                            <>
                              <Button size="sm" variant="danger" aria-label={`Confirm delete ${c.name}`} onClick={() => remove(c.id)}>
                                Confirm delete
                              </Button>
                              <Button size="sm" onClick={() => setDeleting(null)}>
                                Cancel
                              </Button>
                            </>
                          ) : (
                            <Button size="sm" variant="danger" aria-label={`Delete ${c.name}`} onClick={() => setDeleting(c.id)}>
                              Delete
                            </Button>
                          )}
                        </span>
                      </td>
                    )}
                  </tr>
                  {res !== undefined && (
                    <tr>
                      <td colSpan={canEdit ? 5 : 4} className="border-b border-line bg-surface2 px-5 py-2.5 text-sm" data-testid="test-result">
                        {typeof res === "string" ? (
                          <span role="alert" className="text-danger">
                            Test failed: {res}
                          </span>
                        ) : (
                          <span role="status" className="flex flex-wrap items-center gap-2">
                            <DeliveryBadge d={res} />
                            <span className="text-fg2">
                              {res.status === "delivered" ? "Test notification delivered" : "Test notification not delivered"}
                              {res.httpStatus ? `, HTTP ${res.httpStatus}` : ""}
                              {res.error ? `, ${res.error}` : ""} after {res.attempts} {res.attempts === 1 ? "attempt" : "attempts"}.
                            </span>
                          </span>
                        )}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </Table>
      )}
      <Dialog open={editing !== null} onClose={() => setEditing(null)} title={editing === "new" ? "Add alert channel" : "Edit alert channel"}>
        {editing !== null && <AlertChannelForm initial={initialFor(editing)} editing={editing !== "new"} secretSet={editing !== "new" ? editing.secretSet : false} onSubmit={save} onCancel={() => setEditing(null)} />}
      </Dialog>
      <Dialog open={created !== null} onClose={() => setCreated(null)} title="Your webhook signing secret">
        {created?.secret && (
          <div className="space-y-4" data-testid="new-secret">
            <Alert tone="warn">Copy this secret now. It is shown only once. Use it to verify the X-Antibot-Signature header of each delivery.</Alert>
            <code className="block break-all rounded-md bg-surface2 px-3 py-2 font-mono text-[13px] text-fg" data-testid="new-secret-value">
              {created.secret}
            </code>
            <div className="flex items-center justify-between">
              <CopyButton text={created.secret} label="Copy secret" />
              <Button variant="primary" onClick={() => setCreated(null)}>
                I have copied it
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </Card>
  );
}

function DeliveryBadge({ d }: { d: AlertDelivery }) {
  return d.status === "delivered" ? <Badge color="var(--c-human)">Delivered</Badge> : <Badge color="var(--c-bot)">Failed</Badge>;
}

// ---------------- history ----------------

function HistoryCard({ rules, tick }: { rules: AlertRule[]; tick: number }) {
  const [ruleId, setRuleId] = useState("");
  const [items, setItems] = useState<AlertEvent[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    async (after: string | null, replace: boolean) => {
      setLoading(true);
      setError(null);
      try {
        const page = await unwrap(api.GET("/alerts/events", { params: { query: { limit: 25, ...(ruleId ? { ruleId } : {}), ...(after ? { cursor: after } : {}) } } }));
        setItems((prev) => (replace ? page.items : [...prev, ...page.items]));
        setCursor(page.nextCursor);
      } catch (e) {
        setError(errorMessage(e));
      } finally {
        setLoading(false);
      }
    },
    [ruleId],
  );
  useEffect(() => {
    void load(null, true);
  }, [load, tick]);

  return (
    <Card aria-label="Alert history">
      <CardHeader
        title="History"
        subtitle="Fired alerts and what happened to each delivery. Payloads carry counts and ids only, no IP addresses."
        actions={
          <div className="w-52">
            <Select aria-label="Filter by rule" value={ruleId} onChange={(e) => setRuleId(e.target.value)} className="h-8 text-[13px]">
              <option value="">All rules</option>
              {rules.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </Select>
          </div>
        }
      />
      {error && items.length === 0 ? (
        <ErrorState message={error} onRetry={() => void load(null, true)} />
      ) : loading && items.length === 0 ? (
        <div className="space-y-2 p-5" aria-busy="true">
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
        </div>
      ) : items.length === 0 ? (
        <EmptyState title="Nothing fired yet" description="When a rule fires, it shows up here with its delivery results." />
      ) : (
        <>
          <Table caption="Alert history">
            <thead>
              <tr>
                <th className={th}>Time</th>
                <th className={th}>Rule</th>
                <th className={th}>Summary</th>
                <th className={th}>Deliveries</th>
              </tr>
            </thead>
            <tbody>
              {items.map((e) => (
                <tr key={e.id} data-testid="alert-event">
                  <td className={`${td} tnum whitespace-nowrap text-fg2`}>{formatDateTime(e.ts)}</td>
                  <td className={td}>{ruleInfo(e.ruleType).label}</td>
                  <td className={`${td} max-w-[26rem] text-fg2`}>{e.summary}</td>
                  <td className={td}>
                    {e.deliveries.length === 0 ? (
                      <span className="text-muted">No channel</span>
                    ) : (
                      <ul className="space-y-1">
                        {e.deliveries.map((d, i) => (
                          <li key={`${d.channelId}-${i}`} className="flex flex-wrap items-center gap-2 text-xs">
                            <DeliveryBadge d={d} />
                            <span className="text-muted">
                              {d.attempts} {d.attempts === 1 ? "attempt" : "attempts"}
                              {d.httpStatus ? `, HTTP ${d.httpStatus}` : ""}
                              {d.error ? `, ${d.error}` : ""}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
          {cursor && (
            <div className="flex justify-center border-t border-line p-3">
              <Button size="sm" disabled={loading} onClick={() => void load(cursor, false)}>
                {loading ? "Loading" : "Load more"}
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
