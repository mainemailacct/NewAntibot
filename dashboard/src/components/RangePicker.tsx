"use client";

import { useState } from "react";
import { parseInputDate, presetRange, type RangeKey, type TimeRange } from "@/lib/ranges";
import { Button, Input, Segmented } from "./ui";

const OPTIONS: { value: RangeKey; label: string }[] = [
  { value: "24h", label: "24 h" },
  { value: "7d", label: "7 d" },
  { value: "30d", label: "30 d" },
  { value: "custom", label: "Custom" },
];

export function RangePicker({ value, onChange }: { value: TimeRange; onChange: (r: TimeRange) => void }) {
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [error, setError] = useState<string | null>(null);

  function pick(k: RangeKey) {
    if (k === "custom") onChange({ ...value, key: "custom" });
    else onChange(presetRange(k));
  }
  function apply() {
    const f = parseInputDate(from);
    const t = parseInputDate(to, true);
    if (!f || !t) return setError("Choose a start and end date");
    if (new Date(f) >= new Date(t)) return setError("Start must be before end");
    setError(null);
    onChange({ key: "custom", from: f, to: t });
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Segmented label="Time range" value={value.key} options={OPTIONS} onChange={pick} />
      {value.key === "custom" && (
        <div className="flex flex-wrap items-center gap-2">
          <Input type="date" aria-label="From date" value={from} onChange={(e) => setFrom(e.target.value)} className="w-40" />
          <span className="text-muted" aria-hidden>
            to
          </span>
          <Input type="date" aria-label="To date" value={to} onChange={(e) => setTo(e.target.value)} className="w-40" />
          <Button size="sm" variant="primary" onClick={apply}>
            Apply
          </Button>
          {error && (
            <span role="alert" className="text-xs text-danger">
              {error}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
