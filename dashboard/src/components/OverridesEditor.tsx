"use client";

import { useMemo, useState } from "react";
import { useCatalog } from "@/lib/catalog";
import { MAX_OVERRIDES, WEIGHT_MAX, WEIGHT_MIN, validateOverrides, type LinkFormValues } from "@/lib/linkForm";
import { layerTitle, signalLabel } from "@/lib/signals";
import type { SignalDef } from "@/lib/types";
import { Alert, Badge, Button, Input } from "./ui";

type Value = Pick<LinkFormValues, "overrideWeights" | "overrideDisabled">;

/** Advanced: per-link signal weight overrides and disabled signals, backed by the signal catalogue. */
export function OverridesEditor({ value, onChange }: { value: Value; onChange: (p: Partial<Value>) => void }) {
  const { defs, byId, loading, error } = useCatalog();
  const [query, setQuery] = useState("");
  const count = value.overrideWeights.length + value.overrideDisabled.length;
  const [open, setOpen] = useState(count > 0);
  const problem = validateOverrides(value);

  const taken = useMemo(() => new Set([...value.overrideWeights.map((w) => w.id), ...value.overrideDisabled]), [value]);
  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    return defs.filter((d) => !taken.has(d.id) && (d.id.includes(q) || d.description.toLowerCase().includes(q) || signalLabel(d.id).toLowerCase().includes(q))).slice(0, 8);
  }, [defs, query, taken]);

  const setWeight = (d: SignalDef) => {
    onChange({ overrideWeights: [...value.overrideWeights, { id: d.id, weight: String(d.defaultWeight) }] });
    setQuery("");
  };
  const disable = (id: string) => {
    onChange({ overrideDisabled: [...value.overrideDisabled, id], overrideWeights: value.overrideWeights.filter((w) => w.id !== id) });
    setQuery("");
  };

  return (
    <details className="rounded-md border border-line" open={open} onToggle={(e) => setOpen(e.currentTarget.open)} data-testid="overrides-editor">
      <summary className="cursor-pointer select-none px-4 py-3 text-[13px] font-medium text-fg">
        Advanced: signal overrides
        {count > 0 && <span className="ml-2 text-xs font-normal text-muted">{count} active</span>}
      </summary>
      <div className="space-y-4 border-t border-line p-4">
        <p className="text-xs text-muted">
          Change how much a signal counts for this link only, or turn it off. Weights range from {WEIGHT_MIN} to {WEIGHT_MAX}; positive values raise the bot score, negative values lower it. Signals not listed here keep their catalogue default.
        </p>
        <div className="space-y-2">
          <label htmlFor="override-search" className="block text-[13px] font-medium text-fg">
            Search signals
          </label>
          <Input id="override-search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="e.g. webdriver, timezone, l5.tz" autoComplete="off" disabled={loading && !error} />
          {error && <Alert tone="warn">The signal catalogue could not be loaded. Existing overrides are kept, but new ones cannot be added right now.</Alert>}
          {query.trim() && (
            <ul aria-label="Matching signals" className="divide-y divide-line rounded-md border border-line">
              {results.length === 0 ? (
                <li className="px-3 py-2 text-sm text-muted">No signal matches “{query.trim()}”.</li>
              ) : (
                results.map((d) => (
                  <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                    <div className="min-w-0">
                      <div className="truncate text-sm text-fg">{signalLabel(d.id)}</div>
                      <div className="truncate text-xs text-muted">
                        <span className="font-mono">{d.id}</span> / {layerTitle(d.layer)} / default {d.defaultWeight}
                      </div>
                      <div className="text-xs text-muted">{d.description}</div>
                    </div>
                    <div className="flex gap-2">
                      <Button size="sm" aria-label={`Set weight for ${d.id}`} disabled={value.overrideWeights.length >= MAX_OVERRIDES} onClick={() => setWeight(d)}>
                        Set weight
                      </Button>
                      <Button size="sm" aria-label={`Disable ${d.id}`} disabled={value.overrideDisabled.length >= MAX_OVERRIDES} onClick={() => disable(d.id)}>
                        Disable
                      </Button>
                    </div>
                  </li>
                ))
              )}
            </ul>
          )}
        </div>

        {count === 0 ? (
          <p className="text-sm text-muted">No overrides. This link uses the catalogue defaults for every signal.</p>
        ) : (
          <ul aria-label="Active overrides" className="space-y-2">
            {value.overrideWeights.map((w, i) => {
              const def = byId.get(w.id);
              const n = Number(w.weight);
              const bad = w.weight.trim() === "" || !Number.isFinite(n) || n < WEIGHT_MIN || n > WEIGHT_MAX;
              return (
                <li key={w.id} className="flex flex-wrap items-center gap-3 rounded-md bg-surface2 px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm text-fg">{signalLabel(w.id)}</div>
                    <div className="truncate text-xs text-muted">
                      <span className="font-mono">{w.id}</span> / {def ? `default ${def.defaultWeight}` : "not in the catalogue"}
                    </div>
                  </div>
                  <Input
                    type="number"
                    step="0.1"
                    min={WEIGHT_MIN}
                    max={WEIGHT_MAX}
                    aria-label={`Weight for ${w.id}`}
                    invalid={bad}
                    className="w-24"
                    value={w.weight}
                    onChange={(e) => onChange({ overrideWeights: value.overrideWeights.map((x, j) => (j === i ? { ...x, weight: e.target.value } : x)) })}
                  />
                  <Button size="sm" aria-label={`Disable ${w.id}`} onClick={() => disable(w.id)}>
                    Disable
                  </Button>
                  <Button size="sm" variant="ghost" aria-label={`Remove override for ${w.id}`} onClick={() => onChange({ overrideWeights: value.overrideWeights.filter((_, j) => j !== i) })}>
                    Reset
                  </Button>
                </li>
              );
            })}
            {value.overrideDisabled.map((id) => (
              <li key={id} className="flex flex-wrap items-center gap-3 rounded-md bg-surface2 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm text-fg line-through decoration-muted">{signalLabel(id)}</div>
                  <div className="truncate text-xs text-muted">
                    <span className="font-mono">{id}</span> {!byId.has(id) && !loading && "/ not in the catalogue"}
                  </div>
                </div>
                <Badge color="var(--c-muted)">Disabled</Badge>
                <Button size="sm" variant="ghost" aria-label={`Restore ${id}`} onClick={() => onChange({ overrideDisabled: value.overrideDisabled.filter((x) => x !== id) })}>
                  Restore
                </Button>
              </li>
            ))}
          </ul>
        )}
        {problem && <Alert>{problem}</Alert>}
        {count > 0 && (
          <Button size="sm" onClick={() => onChange({ overrideWeights: [], overrideDisabled: [] })}>
            Reset all overrides
          </Button>
        )}
      </div>
    </details>
  );
}
