"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { CopyButton } from "@/components/CopyButton";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, ErrorState, Field, Input, PageHeader, Skeleton } from "@/components/ui";
import { api, errorMessage, isApiError, unwrap } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type { Domain } from "@/lib/types";
import { validateHost, validateUrl } from "@/lib/validation";

const STATUS: Record<Domain["status"], { label: string; color: string }> = {
  pending: { label: "Pending verification", color: "var(--c-challenged)" },
  verified: { label: "Verified", color: "var(--c-human)" },
  failed: { label: "Verification failed", color: "var(--c-bot)" },
};

function RecordRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="grid grid-cols-[6rem_1fr_auto] items-center gap-3 border-b border-line py-2 last:border-b-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-muted">{label}</dt>
      <dd className="min-w-0 break-all font-mono text-[13px] text-fg">{value}</dd>
      <CopyButton text={value} label={`Copy ${label.toLowerCase()}`} />
    </div>
  );
}

function DomainCard({ d, onChange, onRemove }: { d: Domain; onChange: (d: Domain) => void; onRemove: (id: string) => void }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const s = STATUS[d.status];

  async function verify() {
    setBusy(true);
    setErr(null);
    try {
      onChange(await unwrap(api.POST("/domains/{id}/verify", { params: { path: { id: d.id } } })));
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader
        title={<span className="font-mono text-sm">{d.host}</span>}
        subtitle={d.verifiedAt ? `Verified ${formatDateTime(d.verifiedAt)}` : `Added ${formatDateTime(d.createdAt)}`}
        actions={
          <div className="flex items-center gap-2">
            <Badge color={s.color}>{s.label}</Badge>
            {d.status !== "verified" && (
              <Button size="sm" variant="primary" onClick={verify} disabled={busy}>
                {busy ? "Checking DNS" : "Verify"}
              </Button>
            )}
            <Button size="sm" variant="danger" aria-label={`Remove ${d.host}`} onClick={() => onRemove(d.id)}>
              Remove
            </Button>
          </div>
        }
      />
      <div className="space-y-3 p-5">
        {err && <Alert>{err}</Alert>}
        {d.status === "failed" && <Alert tone="warn">We could not find the TXT record yet. DNS changes can take a few minutes to propagate. Check the values below and verify again.</Alert>}
        {d.status !== "verified" ? (
          <>
            <p className="text-sm text-fg2">Add this TXT record at your DNS provider, then press Verify.</p>
            <dl>
              <RecordRow label="Type" value={d.verification.recordType} />
              <RecordRow label="Name" value={d.verification.recordName} />
              <RecordRow label="Value" value={d.verification.recordValue} />
            </dl>
          </>
        ) : (
          <p className="text-sm text-fg2">Ready to use. Choose this domain when creating links.</p>
        )}
        {d.defaultDecoyUrl && <p className="text-xs text-muted">Default decoy: {d.defaultDecoyUrl}</p>}
      </div>
    </Card>
  );
}

export default function DomainsPage() {
  const [items, setItems] = useState<Domain[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [host, setHost] = useState("");
  const [decoy, setDecoy] = useState("");
  const [errors, setErrors] = useState<{ host?: string | null; decoy?: string | null }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setItems((await unwrap(api.GET("/domains", { params: { query: { limit: 100 } } }))).items);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  async function add(ev: FormEvent) {
    ev.preventDefault();
    const e = { host: validateHost(host), decoy: validateUrl(decoy) };
    setErrors(e);
    setFormError(null);
    if (e.host || e.decoy) return;
    setBusy(true);
    try {
      const d = await unwrap(api.POST("/domains", { body: { host: host.trim().toLowerCase(), defaultDecoyUrl: decoy.trim() || null } }));
      setItems((p) => [d, ...p]);
      setHost("");
      setDecoy("");
    } catch (err) {
      if (isApiError(err) && err.status === 409) setErrors({ host: "This domain is already added" });
      else setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    try {
      await unwrap(api.DELETE("/domains/{id}", { params: { path: { id } } }));
      setItems((p) => p.filter((x) => x.id !== id));
    } catch (e) {
      setFormError(errorMessage(e));
    }
  }

  return (
    <>
      <PageHeader title="Domains" description="Serve links from your own domain. Prove ownership with a DNS TXT record." />
      <Card className="mb-6">
        <CardHeader title="Add domain" />
        <form onSubmit={add} noValidate className="grid gap-4 p-5 md:grid-cols-[1fr_1fr_auto] md:items-start">
          <Field label="Host" error={errors.host} hint="For example go.brand.com">
            {(p) => <Input {...p} value={host} onChange={(e) => setHost(e.target.value)} placeholder="go.brand.com" autoComplete="off" spellCheck={false} />}
          </Field>
          <Field label="Default decoy URL" error={errors.decoy} hint="Optional. Bots on this domain are sent here.">
            {(p) => <Input {...p} type="url" value={decoy} onChange={(e) => setDecoy(e.target.value)} placeholder="https://brand.com" />}
          </Field>
          <div className="md:pt-[26px]">
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? "Adding" : "Add domain"}
            </Button>
          </div>
          {formError && (
            <div className="md:col-span-3">
              <Alert>{formError}</Alert>
            </div>
          )}
        </form>
      </Card>
      {error && items.length === 0 ? (
        <Card>
          <ErrorState message={error} onRetry={() => void load()} />
        </Card>
      ) : loading && items.length === 0 ? (
        <Skeleton className="h-40 w-full" />
      ) : items.length === 0 ? (
        <Card>
          <EmptyState title="No custom domains" description="Links currently use the shared default domain." />
        </Card>
      ) : (
        <div className="space-y-4">
          {items.map((d) => (
            <DomainCard key={d.id} d={d} onChange={(n) => setItems((p) => p.map((x) => (x.id === n.id ? n : x)))} onRemove={remove} />
          ))}
        </div>
      )}
    </>
  );
}
