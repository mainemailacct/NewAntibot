"use client";

import { moveRule, newRule, DEVICES, OSES, sortRules } from "@/lib/targeting";
import type { TargetingRule } from "@/lib/types";
import { validateUrl } from "@/lib/validation";
import { CountrySelect } from "./CountrySelect";
import { Button, Checkbox, EmptyState, Field, Input } from "./ui";

function toggle<T extends string>(list: T[] | undefined, v: T): T[] | undefined {
  const cur = list ?? [];
  const next = cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v];
  return next.length ? next : undefined;
}

/**
 * Targeting rules editor. Rules are shown in evaluation order (highest priority first);
 * the first rule whose specified fields all match wins. Omitted fields match anything.
 */
export function TargetingEditor({ value, onChange }: { value: TargetingRule[]; onChange: (v: TargetingRule[]) => void }) {
  const rules = sortRules(value);

  function patch(id: string, p: Partial<TargetingRule>) {
    onChange(value.map((r) => (r.id === id ? { ...r, ...p } : r)));
  }
  function patchMatch(id: string, p: Partial<TargetingRule["match"]>) {
    const r = value.find((x) => x.id === id);
    if (!r) return;
    const match = { ...r.match, ...p };
    for (const k of Object.keys(match) as (keyof typeof match)[]) if (match[k] === undefined || match[k]?.length === 0) delete match[k];
    patch(id, { match });
  }

  return (
    <div className="space-y-3">
      {rules.length === 0 ? (
        <div className="rounded-md border border-dashed border-linestrong">
          <EmptyState title="No targeting rules" description="Every visitor goes to the main destination. Add a rule to route by country, device or operating system." />
        </div>
      ) : (
        <ol className="space-y-3" aria-label="Targeting rules">
          {rules.map((r, i) => {
            const destErr = validateUrl(r.destinationUrl, { required: true });
            return (
              <li key={r.id} className="rounded-lg border border-line bg-surface p-4" data-testid="rule">
                <div className="mb-3 flex items-center justify-between gap-3">
                  <span className="text-[13px] font-semibold text-fg">Rule {i + 1}</span>
                  <div className="flex items-center gap-1">
                    <Button size="sm" variant="ghost" aria-label={`Move rule ${i + 1} up`} disabled={i === 0} onClick={() => onChange(moveRule(value, i, -1))}>
                      Up
                    </Button>
                    <Button size="sm" variant="ghost" aria-label={`Move rule ${i + 1} down`} disabled={i === rules.length - 1} onClick={() => onChange(moveRule(value, i, 1))}>
                      Down
                    </Button>
                    <Button size="sm" variant="danger" aria-label={`Remove rule ${i + 1}`} onClick={() => onChange(value.filter((x) => x.id !== r.id))}>
                      Remove
                    </Button>
                  </div>
                </div>
                <div className="grid gap-4 md:grid-cols-[7rem_1fr]">
                  <Field label="Priority" hint="Higher runs first">
                    {(p) => (
                      <Input {...p} type="number" value={r.priority} onChange={(e) => patch(r.id, { priority: e.target.value === "" ? 0 : Math.trunc(Number(e.target.value)) })} />
                    )}
                  </Field>
                  <Field label="Countries" hint="Leave empty to match any country">
                    {(p) => <CountrySelect id={p.id} label={`Countries for rule ${i + 1}`} value={r.match.countries ?? []} onChange={(c) => patchMatch(r.id, { countries: c })} />}
                  </Field>
                </div>
                <div className="mt-4 grid gap-4 md:grid-cols-2">
                  <fieldset>
                    <legend className="mb-1.5 text-[13px] font-medium text-fg">Devices</legend>
                    <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                      {DEVICES.map((d) => (
                        <Checkbox key={d} label={d} checked={r.match.devices?.includes(d) ?? false} onChange={() => patchMatch(r.id, { devices: toggle(r.match.devices, d) })} />
                      ))}
                    </div>
                  </fieldset>
                  <fieldset>
                    <legend className="mb-1.5 text-[13px] font-medium text-fg">Operating systems</legend>
                    <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                      {OSES.map((o) => (
                        <Checkbox key={o} label={o} checked={r.match.os?.includes(o) ?? false} onChange={() => patchMatch(r.id, { os: toggle(r.match.os, o) })} />
                      ))}
                    </div>
                  </fieldset>
                </div>
                <div className="mt-4">
                  <Field label="Destination for matching visitors" error={r.destinationUrl && destErr ? destErr : null}>
                    {(p) => <Input {...p} type="url" inputMode="url" placeholder="https://apps.apple.com/..." value={r.destinationUrl} onChange={(e) => patch(r.id, { destinationUrl: e.target.value })} />}
                  </Field>
                </div>
              </li>
            );
          })}
        </ol>
      )}
      <Button onClick={() => onChange([...value, newRule(value)])}>Add rule</Button>
    </div>
  );
}
