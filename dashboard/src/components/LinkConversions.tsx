"use client";

import { api, unwrap } from "@/lib/api";
import type { TimeRange } from "@/lib/ranges";
import { useAsync } from "@/lib/useAsync";
import { ConversionStatsView } from "./ConversionStatsView";
import { Card, ErrorState } from "./ui";

/** Per-link conversion statistics (the Conversions view scoped with `linkId`). */
export function LinkConversions({ linkId, range }: { linkId: string; range: TimeRange }) {
  const state = useAsync(() => unwrap(api.GET("/analytics/conversions", { params: { query: { from: range.from, to: range.to, linkId } } })), [linkId, range.from, range.to]);
  return (
    <section aria-label="Link conversions" className="space-y-3" data-testid="link-conversions">
      <h3 className="text-base font-semibold tracking-tight">Conversions</h3>
      {state.error && !state.data ? (
        <Card>
          <ErrorState message={state.error} onRetry={state.reload} />
        </Card>
      ) : (
        <ConversionStatsView stats={state.data} loading={state.loading && !state.data} showLists={false} />
      )}
    </section>
  );
}
