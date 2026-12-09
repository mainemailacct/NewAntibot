"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { CreateLinkDialog } from "@/components/CreateLinkDialog";
import { Badge, Button, Card, EmptyState, ErrorState, Input, PageHeader, Select, Skeleton, Table, td, th } from "@/components/ui";
import { api, errorMessage, unwrap } from "@/lib/api";
import { formatCount, formatDate, titleCase } from "@/lib/format";
import type { Link as LinkT, LinkStatus } from "@/lib/types";
import { useDebounced } from "@/lib/useAsync";

const MODE_COLOR = { strict: "var(--c-bot)", balanced: "var(--c-whitelist)", permissive: "var(--c-human)" } as const;
const STATUS_COLOR: Record<LinkStatus, string> = { active: "var(--c-human)", paused: "var(--c-challenged)", disabled: "var(--c-muted)", disabled_abuse: "var(--c-bot)" };

export default function LinksPage() {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<LinkStatus | "">("");
  const dq = useDebounced(q);
  const [items, setItems] = useState<LinkT[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const load = useCallback(
    async (after: string | null, replace: boolean) => {
      setLoading(true);
      setError(null);
      try {
        const page = await unwrap(api.GET("/links", { params: { query: { limit: 25, ...(dq ? { q: dq } : {}), ...(status ? { status } : {}), ...(after ? { cursor: after } : {}) } } }));
        setItems((prev) => (replace ? page.items : [...prev, ...page.items]));
        setCursor(page.nextCursor);
      } catch (e) {
        setError(errorMessage(e));
      } finally {
        setLoading(false);
      }
    },
    [dq, status],
  );

  useEffect(() => {
    void load(null, true);
  }, [load]);

  const filtered = dq || status;

  return (
    <>
      <PageHeader
        title="Links"
        description="Protected redirect links. Open a link to change its protection, targeting and limits."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            Create link
          </Button>
        }
      />
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-line p-4">
          <Input aria-label="Search links" type="search" placeholder="Search slug, title or destination" value={q} onChange={(e) => setQ(e.target.value)} className="max-w-sm" />
          <Select aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value as LinkStatus | "")} className="w-44">
            <option value="">All statuses</option>
            <option value="active">Active</option>
            <option value="paused">Paused</option>
            <option value="disabled">Disabled</option>
            <option value="disabled_abuse">Disabled (abuse)</option>
          </Select>
        </div>
        {error && items.length === 0 ? (
          <ErrorState message={error} onRetry={() => void load(null, true)} />
        ) : loading && items.length === 0 ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 6 }, (_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : items.length === 0 ? (
          <EmptyState
            title={filtered ? "No links match your filters" : "No links yet"}
            description={filtered ? "Try a different search or clear the status filter." : "Create your first protected link to start collecting traffic data."}
            action={!filtered && <Button variant="primary" onClick={() => setCreating(true)}>Create link</Button>}
          />
        ) : (
          <>
            <Table caption="Links">
              <thead>
                <tr>
                  <th className={th}>Slug</th>
                  <th className={th}>Destination</th>
                  <th className={th}>Status</th>
                  <th className={th}>Protection</th>
                  <th className={`${th} text-right`}>Clicks</th>
                  <th className={th}>Created</th>
                </tr>
              </thead>
              <tbody>
                {items.map((l) => (
                  <tr key={l.id} className="hover:bg-surface2/60">
                    <td className={td}>
                      <Link href={`/links/${l.id}`} className="font-medium text-accent hover:underline">
                        /{l.slug}
                      </Link>
                      {l.title && <div className="max-w-[14rem] truncate text-xs text-muted">{l.title}</div>}
                    </td>
                    <td className={`${td} max-w-[22rem] truncate text-fg2`} title={l.destinationUrl}>
                      {l.destinationUrl}
                    </td>
                    <td className={td}>
                      <Badge color={STATUS_COLOR[l.status]}>{titleCase(l.status)}</Badge>
                    </td>
                    <td className={td}>
                      <Badge color={MODE_COLOR[l.protection.mode]}>{titleCase(l.protection.mode)}</Badge>
                    </td>
                    <td className={`${td} tnum text-right`}>{formatCount(l.clickCount)}</td>
                    <td className={`${td} whitespace-nowrap text-fg2`}>{formatDate(l.createdAt)}</td>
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
      <CreateLinkDialog open={creating} onClose={() => setCreating(false)} />
    </>
  );
}
