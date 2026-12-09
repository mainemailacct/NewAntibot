"use client";

import { useState, type FormEvent } from "react";
import { CopyButton } from "@/components/CopyButton";
import { Alert, Badge, Button, Card, Checkbox, Dialog, EmptyState, ErrorState, Field, Input, PageHeader, Skeleton, Table, td, th } from "@/components/ui";
import { api, errorMessage, unwrap } from "@/lib/api";
import { formatDate, formatDateTime } from "@/lib/format";
import { isAdmin, useSession } from "@/lib/session";
import type { ApiKey, ApiKeyScope } from "@/lib/types";
import { useAsync } from "@/lib/useAsync";

const SCOPES: { value: ApiKeyScope; label: string; help: string }[] = [
  { value: "links:read", label: "links:read", help: "List and read links and QR codes" },
  { value: "links:write", label: "links:write", help: "Create, change and delete links" },
  { value: "analytics:read", label: "analytics:read", help: "Read analytics, the decision log, signals and the live stream" },
  { value: "whitelist:write", label: "whitelist:write", help: "Read and change the IP whitelist" },
  { value: "conversions:write", label: "conversions:write", help: "Report conversions with the server postback" },
  { value: "risk:write", label: "risk:write", help: "Score logins with the login-risk API" },
  { value: "alerts:write", label: "alerts:write", help: "Manage alert rules and channels (the key acts with your role)" },
];

export default function ApiKeysPage() {
  const { role } = useSession();
  const admin = isAdmin(role);
  const state = useAsync(() => (admin ? unwrap(api.GET("/api-keys", { params: { query: { limit: 100 } } })) : Promise.resolve(null)), [admin]);
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<{ key: string; apiKey: ApiKey } | null>(null);
  const [revoking, setRevoking] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  if (!admin) {
    return (
      <>
        <PageHeader title="API keys" />
        <Card>
          <EmptyState title="Owners and admins only" description="Ask an owner or admin of your organisation to create API keys." />
        </Card>
      </>
    );
  }

  async function revoke(id: string) {
    setActionError(null);
    try {
      await unwrap(api.DELETE("/api-keys/{id}", { params: { path: { id } } }));
      setRevoking(null);
      state.reload();
    } catch (e) {
      setActionError(errorMessage(e));
    }
  }

  const items = state.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="API keys"
        description="Keys let scripts and integrations call the API with `Authorization: Bearer <key>`. A key acts with your role, limited to the scopes you choose."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            Create API key
          </Button>
        }
      />
      {actionError && (
        <div className="mb-4">
          <Alert>{actionError}</Alert>
        </div>
      )}
      <Card>
        {state.error && !state.data ? (
          <ErrorState message={state.error} onRetry={state.reload} />
        ) : state.loading && !state.data ? (
          <div className="space-y-2 p-5">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : items.length === 0 ? (
          <EmptyState title="No API keys yet" description="Create a key to call the API from a script." action={<Button variant="primary" onClick={() => setCreating(true)}>Create API key</Button>} />
        ) : (
          <Table caption="API keys">
            <thead>
              <tr>
                <th className={th}>Name</th>
                <th className={th}>Key</th>
                <th className={th}>Scopes</th>
                <th className={th}>Created</th>
                <th className={th}>Last used</th>
                <th className={th}>Expires</th>
                <th className={th}>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((k) => (
                <tr key={k.id}>
                  <td className={`${td} font-medium`}>{k.name}</td>
                  <td className={`${td} font-mono text-[13px] text-fg2`}>ab_{k.prefix}_…</td>
                  <td className={td}>
                    <span className="flex flex-wrap gap-1">
                      {k.scopes.map((s) => (
                        <Badge key={s}>{s}</Badge>
                      ))}
                    </span>
                  </td>
                  <td className={`${td} tnum text-fg2`}>{formatDate(k.createdAt)}</td>
                  <td className={`${td} tnum text-fg2`}>{k.lastUsedAt ? formatDateTime(k.lastUsedAt) : "Never"}</td>
                  <td className={`${td} tnum text-fg2`}>{k.expiresAt ? formatDate(k.expiresAt) : "Never"}</td>
                  <td className={`${td} text-right`}>
                    {revoking === k.id ? (
                      <span className="inline-flex gap-2">
                        <Button size="sm" variant="danger" aria-label={`Confirm revoke ${k.name}`} onClick={() => revoke(k.id)}>
                          Confirm revoke
                        </Button>
                        <Button size="sm" onClick={() => setRevoking(null)}>
                          Cancel
                        </Button>
                      </span>
                    ) : (
                      <Button size="sm" variant="danger" aria-label={`Revoke ${k.name}`} onClick={() => setRevoking(k.id)}>
                        Revoke
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>

      <CreateKeyDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(c) => {
          setCreating(false);
          setCreated(c);
          state.reload();
        }}
      />
      <Dialog open={created !== null} onClose={() => setCreated(null)} title="Your new API key">
        {created && (
          <div className="space-y-4" data-testid="new-key">
            <Alert tone="warn">Copy this key now. For security it is shown only once and cannot be retrieved later.</Alert>
            <code className="block break-all rounded-md bg-surface2 px-3 py-2 font-mono text-[13px] text-fg" data-testid="new-key-value">
              {created.key}
            </code>
            <div className="flex items-center justify-between">
              <CopyButton text={created.key} label="Copy key" />
              <Button variant="primary" onClick={() => setCreated(null)}>
                I have copied it
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </>
  );
}

function CreateKeyDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (c: { key: string; apiKey: ApiKey }) => void }) {
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiKeyScope[]>([]);
  const [expires, setExpires] = useState("");
  const [errors, setErrors] = useState<{ name?: string; scopes?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const e: typeof errors = {};
    if (!name.trim()) e.name = "Required";
    if (scopes.length === 0) e.scopes = "Choose at least one scope";
    setErrors(e);
    setFormError(null);
    if (Object.keys(e).length > 0) return;
    setBusy(true);
    try {
      const res = await unwrap(api.POST("/api-keys", { body: { name: name.trim(), scopes, expiresAt: expires ? new Date(`${expires}T23:59:59`).toISOString() : null } }));
      setName("");
      setScopes([]);
      setExpires("");
      onCreated(res);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onClose={onClose} title="Create API key">
      <form onSubmit={submit} noValidate className="space-y-4">
        {formError && <Alert>{formError}</Alert>}
        <Field label="Name" error={errors.name} hint="For example the integration that will use it.">
          {(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder="CI pipeline" autoComplete="off" />}
        </Field>
        <fieldset className="space-y-2" aria-describedby={errors.scopes ? "scopes-err" : undefined}>
          <legend className="text-[13px] font-medium text-fg">Scopes</legend>
          {SCOPES.map((s) => (
            <div key={s.value}>
              <Checkbox
                label={s.label}
                checked={scopes.includes(s.value)}
                onChange={(e) => setScopes((cur) => (e.target.checked ? [...cur, s.value] : cur.filter((x) => x !== s.value)))}
              />
              <p className="ml-6 text-xs text-muted">{s.help}</p>
            </div>
          ))}
          {errors.scopes && (
            <p id="scopes-err" role="alert" className="text-xs text-danger">
              {errors.scopes}
            </p>
          )}
        </fieldset>
        <Field label="Expires (optional)" hint="Leave empty for a key that does not expire.">
          {(p) => <Input {...p} type="date" value={expires} onChange={(e) => setExpires(e.target.value)} className="w-44" />}
        </Field>
        <div className="flex justify-end gap-2 pt-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Creating" : "Create key"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
