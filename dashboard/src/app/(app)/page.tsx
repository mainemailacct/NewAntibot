"use client";

import { useState } from "react";
import { AnalyticsPanel } from "@/components/AnalyticsPanel";
import { LiveFeed } from "@/components/LiveFeed";
import { RangePicker } from "@/components/RangePicker";
import { PageHeader } from "@/components/ui";
import { presetRange, type TimeRange } from "@/lib/ranges";

export default function OverviewPage() {
  const [range, setRange] = useState<TimeRange>(() => presetRange("24h"));
  return (
    <>
      <PageHeader title="Overview" description="Traffic quality across all of your links." actions={<RangePicker value={range} onChange={setRange} />} />
      <div className="space-y-6">
        <AnalyticsPanel range={range} />
        <LiveFeed />
      </div>
    </>
  );
}
