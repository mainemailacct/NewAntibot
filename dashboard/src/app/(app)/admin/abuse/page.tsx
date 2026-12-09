"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { Alert, Badge, Button, Card, EmptyState, ErrorState, Input, PageHeader, Select, Skeleton, Table, td, th } from "@/components/ui";
import { api, errorMessage, isApiError, unwrap } from "@/lib/api";
import { formatDateTime, titleCase } from "@/lib/format";
import { isPlatformAdmin, useSession } from "@/lib/session";
import type { AbuseStatus, AdminAbuseReport } from "@/lib/types";
import { useDebounced } from "@/lib/useAsync";

const COLOR: Record<AbuseStatus, string> = { open: "var(--c-challenged)", actioned: "var(--c-bot)", dismissed: "var(--c-muted)" };

export default function PlatformAbusePage() {
  const me = useSession();
  const router = useRouter();
  const admin = isPlatformAdmin(me);
  const [status, setStatus] = useState<AbuseStatus | "">("open");
  const [items, setItems] = useState<AdminAbuseReport[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [host, setHost] = useState("");
  const hostQ = useDebounced(host.trim(), 300);
  const [pending, setPending] = useState<string | null>(null);

  const load = useCallback(
    async (after: string | null, replace: boolean) => {
      if (!admin) return;
      setLoading(true);
      setError(null);
      try {
        const page = await unwrap(api.GET("/admin/abuse/reports", { params: { query: { limit: 25, ...(status ? { status } : {}), ...(hostQ ? { host: hostQ } : {}), ...(after ? { cursor: after } : {}) } } }));
        setItems((p) => (replace ? page.items : [...p, ...page.items]));
        setCursor(page.nextCursor);
      } catch (e) {
        if (isApiError(e) && e.status === 401) router.replace("/login");
        setError(errorMessage(e));
      } finally {
        setLoading(false);
      }
    },
    [admin, status, hostQ, router],
  );
  useEffect(() => {
    void load(null, true);
  }, [load]);

  async function decide(id: string, next: AbuseStatus) {
    setPending(id);
    setActionError(null);
    try {
      const updated = await unwrap(api.PATCH("/admin/abuse/reports/{id}", { params: { path: { id } }, body: { status: next } }));
      setItems((p) => (status && updated.status !== status ? p.filter((x) => x.id !== id) : p.map((x) => (x.id === id ? updated : x))));
    } catch (e) {
      setActionError(errorMessage(e));
    } finally {
      setPending(null);
    }
  }

  const shown = items;

  if (!admin) {
    return (
      <>
        <PageHeader title="Platform abuse triage" />
        <Card>
          <EmptyState title="Platform administrators only" description="This page triages abuse reports across all organisations." />
        </Card>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Platform abuse triage"
        description="Reports from the public form across every organisation. Taking down a report disables the reported link in its organisation immediately."
        actions={
          <>
          <Input aria-label="Filter by host" placeholder="Filter by host" value={host} onChange={(e) => setHost(e.target.value)} className="w-48" />
          <Select aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value as AbuseStatus | "")} className="w-40">
            <option value="">All reports</option>
            <option value="open">Open</option>
            <option value="actioned">Actioned</option>
            <option value="dismissed">Dismissed</option>
          </Select>
          </>
        }
      />
      {actionError && (
        <div className="mb-4">
          <Alert>{actionError}</Alert>
        </div>
      )}
      <Card>
        {error && items.length === 0 ? (
          <ErrorState message={error} onRetry={() => void load(null, true)} />
        ) : loading && items.length === 0 ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-12 w-full" />
            ))}
          </div>
        ) : shown.length === 0 ? (
          <EmptyState title={status === "open" ? "No open reports" : "No reports"} description={items.length > 0 ? "No report matches this host filter." : "New reports appear here as they are submitted."} />
        ) : (
          <>
            <Table caption="Abuse reports across organisations">
              <thead>
                <tr>
                  <th className={th}>Reported URL</th>
                  <th className={th}>Organisation</th>
                  <th className={th}>Reason</th>
                  <th className={th}>Details</th>
                  <th className={th}>Status</th>
                  <th className={th}>Received</th>
                  <th className={th}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.id}>
                    <td className={`${td} max-w-[16rem] truncate font-mono text-[13px]`} title={r.url}>
                      {r.url}
                    </td>
                    <td className={`${td} font-mono text-[12px] text-fg2`} title={r.orgId ?? undefined} data-testid="report-org">
                      {r.orgId ? r.orgId.slice(0, 8) : <span className="font-sans text-muted">Unknown link</span>}
                    </td>
                    <td className={td}>{titleCase(r.reason)}</td>
                    <td className={`${td} max-w-[18rem] truncate text-fg2`} title={r.details ?? ""}>
                      {r.details || <span className="text-muted">None</span>}
                    </td>
                    <td className={td}>
                      <Badge color={COLOR[r.status]}>{titleCase(r.status)}</Badge>
                    </td>
                    <td className={`${td} whitespace-nowrap text-fg2`}>{formatDateTime(r.createdAt)}</td>
                    <td className={`${td} whitespace-nowrap text-right`}>
                      {r.status === "open" && (
                        <div className="flex justify-end gap-2">
                          <Button size="sm" variant="danger" disabled={pending === r.id} onClick={() => decide(r.id, "actioned")}>
                            Take down
                          </Button>
                          <Button size="sm" disabled={pending === r.id} onClick={() => decide(r.id, "dismissed")}>
                            Dismiss
                          </Button>
                        </div>
                      )}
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
