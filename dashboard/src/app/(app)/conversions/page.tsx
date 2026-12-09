"use client";

import { useState } from "react";
import { ConversionStatsView } from "@/components/ConversionStatsView";
import { RangePicker } from "@/components/RangePicker";
import { Card, ErrorState, PageHeader, Select } from "@/components/ui";
import { api, unwrap } from "@/lib/api";
import { presetRange, type TimeRange } from "@/lib/ranges";
import { useAsync } from "@/lib/useAsync";

export default function ConversionsPage() {
  const [range, setRange] = useState<TimeRange>(() => presetRange("30d"));
  const [linkId, setLinkId] = useState("");
  const links = useAsync(() => unwrap(api.GET("/links", { params: { query: { limit: 200 } } })), []);
  const state = useAsync(
    () => unwrap(api.GET("/analytics/conversions", { params: { query: { from: range.from, to: range.to, ...(linkId ? { linkId } : {}) } } })),
    [range.from, range.to, linkId],
  );
  const names = new Map((links.data?.items ?? []).map((l) => [l.id, l.title || `/${l.slug}`]));
  const linkName = (id: string) => names.get(id) ?? id;

  return (
    <>
      <PageHeader
        title="Conversions"
        description="Conversions reported through the pixel or the server postback, joined to each request's final verdict. A conversion by a bot is a fraud signal."
        actions={
          <>
            <div className="w-56">
              <Select aria-label="Link" value={linkId} onChange={(e) => setLinkId(e.target.value)} className="h-8 text-[13px]">
                <option value="">All links</option>
                {(links.data?.items ?? []).map((l) => (
                  <option key={l.id} value={l.id}>
                    {linkName(l.id)}
                  </option>
                ))}
              </Select>
            </div>
            <RangePicker value={range} onChange={setRange} />
          </>
        }
      />
      {state.error && !state.data ? (
        <Card>
          <ErrorState message={state.error} onRetry={state.reload} />
        </Card>
      ) : (
        <ConversionStatsView stats={state.data} loading={state.loading && !state.data} linkName={linkName} />
      )}
    </>
  );
}
