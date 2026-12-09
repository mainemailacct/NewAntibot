"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Alert, Button, Card, CardHeader, EmptyState, ErrorState, Field, Input, PageHeader, Skeleton, Table, td, th } from "@/components/ui";
import { api, errorMessage, isApiError, unwrap } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type { WhitelistEntry } from "@/lib/types";
import { validateCidr } from "@/lib/validation";

export default function WhitelistPage() {
  const [items, setItems] = useState<WhitelistEntry[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [cidr, setCidr] = useState("");
  const [note, setNote] = useState("");
  const [cidrError, setCidrError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (after: string | null, replace: boolean) => {
    setLoading(true);
    setError(null);
    try {
      const page = await unwrap(api.GET("/whitelist", { params: { query: { limit: 50, ...(after ? { cursor: after } : {}) } } }));
      setItems((p) => (replace ? page.items : [...p, ...page.items]));
      setCursor(page.nextCursor);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    void load(null, true);
  }, [load]);

  async function add(ev: FormEvent) {
    ev.preventDefault();
    const err = validateCidr(cidr);
    setCidrError(err);
    setFormError(null);
    if (err) return;
    setBusy(true);
    try {
      const entry = await unwrap(api.POST("/whitelist", { body: { cidr: cidr.trim(), note: note.trim() || null } }));
      setItems((p) => [entry, ...p]);
      setCidr("");
      setNote("");
    } catch (e) {
      if (isApiError(e) && e.status === 409) setCidrError("This address is already whitelisted");
      else if (isApiError(e) && e.status === 400) setCidrError(e.message);
      else setFormError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    try {
      await unwrap(api.DELETE("/whitelist/{id}", { params: { path: { id } } }));
      setItems((p) => p.filter((x) => x.id !== id));
    } catch (e) {
      setFormError(errorMessage(e));
    }
  }

  return (
    <>
      <PageHeader title="Whitelist" description="Whitelisted addresses always reach the destination, regardless of any signal. Use it for your office, QA and monitoring." />
      <div className="mb-4">
        <Alert tone="info">Changes take effect at the edge within 30 s.</Alert>
      </div>
      <Card className="mb-6">
        <CardHeader title="Add address" />
        <form onSubmit={add} noValidate className="grid gap-4 p-5 md:grid-cols-[1fr_1fr_auto] md:items-start">
          <Field label="IP address or CIDR" error={cidrError} hint="For example 203.0.113.7 or 203.0.113.0/24">
            {(p) => <Input {...p} value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="203.0.113.0/24" autoComplete="off" spellCheck={false} />}
          </Field>
          <Field label="Note">
            {(p) => <Input {...p} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Office network" maxLength={200} />}
          </Field>
          <div className="md:pt-[26px]">
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? "Adding" : "Add to whitelist"}
            </Button>
          </div>
          {formError && (
            <div className="md:col-span-3">
              <Alert>{formError}</Alert>
            </div>
          )}
        </form>
      </Card>
      <Card>
        <CardHeader title="Whitelisted addresses" />
        {error && items.length === 0 ? (
          <ErrorState message={error} onRetry={() => void load(null, true)} />
        ) : loading && items.length === 0 ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 3 }, (_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : items.length === 0 ? (
          <EmptyState title="Nothing whitelisted" description="Add an address above. It will bypass all bot checks." />
        ) : (
          <>
            <Table caption="Whitelisted addresses">
              <thead>
                <tr>
                  <th className={th}>Address</th>
                  <th className={th}>Note</th>
                  <th className={th}>Added</th>
                  <th className={th}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((w) => (
                  <tr key={w.id}>
                    <td className={`${td} font-mono text-[13px]`}>{w.cidr}</td>
                    <td className={`${td} text-fg2`}>{w.note || <span className="text-muted">No note</span>}</td>
                    <td className={`${td} whitespace-nowrap text-fg2`}>{formatDateTime(w.createdAt)}</td>
                    <td className={`${td} text-right`}>
                      <Button size="sm" variant="danger" aria-label={`Delete ${w.cidr}`} onClick={() => remove(w.id)}>
                        Delete
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
            {cursor && (
              <div className="flex justify-center border-t border-line p-3">
                <Button size="sm" disabled={loading} onClick={() => void load(cursor, false)}>
                  Load more
                </Button>
              </div>
            )}
          </>
        )}
      </Card>
    </>
  );
}
