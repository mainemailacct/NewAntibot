"use client";

import { useState, type FormEvent } from "react";
import { COOLDOWN_OPTIONS, RULE_TYPES, WINDOW_OPTIONS, defaultThreshold, hasRuleErrors, ruleInfo, validateRule, type RuleErrors, type RuleFormValues } from "@/lib/alerts";
import { errorMessage } from "@/lib/api";
import type { AlertChannel, AlertRuleType } from "@/lib/types";
import { Alert, Button, Checkbox, Field, Input, Select } from "./ui";

/** Create / edit form of an alert rule. `onSubmit` throws to show a server error. */
export function AlertRuleForm({
  initial,
  channels,
  links,
  editing,
  onSubmit,
  onCancel,
}: {
  initial: RuleFormValues;
  channels: AlertChannel[];
  links: { id: string; label: string }[];
  editing?: boolean;
  onSubmit: (v: RuleFormValues) => Promise<void>;
  onCancel: () => void;
}) {
  const [v, setV] = useState<RuleFormValues>(initial);
  const [errors, setErrors] = useState<RuleErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const info = ruleInfo(v.type);
  const windowCustom = !WINDOW_OPTIONS.some((o) => String(o.value) === v.windowSeconds);
  const cooldownCustom = !COOLDOWN_OPTIONS.some((o) => String(o.value) === v.cooldownSeconds);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const e = validateRule(v);
    setErrors(e);
    setFormError(null);
    if (hasRuleErrors(e)) return;
    setBusy(true);
    try {
      await onSubmit(v);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} noValidate className="space-y-4" aria-label={editing ? "Edit alert rule" : "New alert rule"}>
      {formError && <Alert>{formError}</Alert>}
      <Field label="Name" error={errors.name}>
        {(p) => <Input {...p} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="Bot spike on campaigns" autoComplete="off" />}
      </Field>
      <Field label="Type" hint={info.description}>
        {(p) => (
          <Select
            {...p}
            value={v.type}
            disabled={editing}
            onChange={(e) => {
              const type = e.target.value as AlertRuleType;
              setV({ ...v, type, threshold: defaultThreshold(type) });
              setErrors({});
            }}
          >
            {RULE_TYPES.map((r) => (
              <option key={r.type} value={r.type}>
                {r.label}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <fieldset className="grid gap-4 sm:grid-cols-2">
        <legend className="mb-2 text-[13px] font-medium text-fg">Threshold</legend>
        {info.fields.map((f) => (
          <Field key={`${v.type}-${f.key}`} label={f.label} error={errors.fields?.[f.key]} hint={f.help}>
            {(p) => (
              <Input
                {...p}
                type="number"
                inputMode="decimal"
                step={f.integer ? 1 : "any"}
                min={f.min}
                max={f.max}
                value={v.threshold[f.key] ?? ""}
                onChange={(e) => setV({ ...v, threshold: { ...v.threshold, [f.key]: e.target.value } })}
              />
            )}
          </Field>
        ))}
      </fieldset>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Window" error={errors.windowSeconds} hint="The period the rule looks at.">
          {(p) => (
            <Select {...p} value={windowCustom ? "custom" : v.windowSeconds} onChange={(e) => e.target.value !== "custom" && setV({ ...v, windowSeconds: e.target.value })}>
              {WINDOW_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
              {windowCustom && <option value="custom">{v.windowSeconds} s (custom)</option>}
            </Select>
          )}
        </Field>
        <Field label="Cooldown" error={errors.cooldownSeconds} hint="Minimum time between two alerts of this rule.">
          {(p) => (
            <Select {...p} value={cooldownCustom ? "custom" : v.cooldownSeconds} onChange={(e) => e.target.value !== "custom" && setV({ ...v, cooldownSeconds: e.target.value })}>
              {COOLDOWN_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
              {cooldownCustom && <option value="custom">{v.cooldownSeconds} s (custom)</option>}
            </Select>
          )}
        </Field>
      </div>
      <Field label="Link" hint="Restrict the rule to one link, or watch the whole organisation.">
        {(p) => (
          <Select {...p} value={v.linkId} onChange={(e) => setV({ ...v, linkId: e.target.value })}>
            <option value="">All links</option>
            {links.map((l) => (
              <option key={l.id} value={l.id}>
                {l.label}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <fieldset className="space-y-2">
        <legend className="text-[13px] font-medium text-fg">Channels</legend>
        {channels.length === 0 ? (
          <p className="text-xs text-muted">No channels yet. Add a webhook or Telegram channel first; a rule without channels is only recorded in the history.</p>
        ) : (
          channels.map((c) => (
            <div key={c.id}>
              <Checkbox
                label={`${c.name} (${c.type})`}
                checked={v.channelIds.includes(c.id)}
                onChange={(e) => setV({ ...v, channelIds: e.target.checked ? [...v.channelIds, c.id] : v.channelIds.filter((x) => x !== c.id) })}
              />
            </div>
          ))
        )}
      </fieldset>
      <Checkbox label="Rule enabled" checked={v.enabled} onChange={(e) => setV({ ...v, enabled: e.target.checked })} />
      <div className="flex justify-end gap-2 pt-2">
        <Button onClick={onCancel}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? "Saving" : editing ? "Save rule" : "Create rule"}
        </Button>
      </div>
    </form>
  );
}
