"use client";

import type { ReactNode } from "react";
import type { FormErrors, LinkFormValues } from "@/lib/linkForm";
import type { BotAction, ChallengeType, Domain, LinkStatus, Mode, ParamMode, SensorMode } from "@/lib/types";
import { CountrySelect } from "./CountrySelect";
import { OverridesEditor } from "./OverridesEditor";
import { TargetingEditor } from "./TargetingEditor";
import { Alert, Button, Card, CardHeader, Field, Input, Segmented, Select } from "./ui";

interface Props {
  values: LinkFormValues;
  errors: FormErrors;
  onChange: (patch: Partial<LinkFormValues>) => void;
  creating?: boolean;
  full?: boolean;
  /** false = the organisation has no CAPTCHA provider (the option is disabled with a hint); undefined = unknown. */
  captchaAvailable?: boolean;
  /** The organisation's verified custom domains, for the create-only Domain field. */
  domains?: Domain[];
}

const MODES: { value: Mode; label: string }[] = [
  { value: "permissive", label: "Permissive" },
  { value: "balanced", label: "Balanced" },
  { value: "strict", label: "Strict" },
];
const MODE_HELP: Record<Mode, string> = {
  permissive: "Fewest challenges, only blocks clear bots. Never shows an interactive challenge.",
  balanced: "Recommended. Challenges uncertain traffic invisibly and deceives clear bots.",
  strict: "Challenges earlier and blocks sooner. Higher chance of challenging real visitors.",
};
const CHALLENGES: { value: ChallengeType; label: string }[] = [
  { value: "none", label: "None (never challenge)" },
  { value: "invisible", label: "Invisible" },
  { value: "pow", label: "Proof of work (default)" },
  { value: "interactive", label: "Interactive" },
  { value: "captcha", label: "External CAPTCHA" },
];
export const CHALLENGE_HELP: Record<ChallengeType, string> = {
  none: "Ambiguous visitors are never challenged; the sensor is off for this link.",
  invisible: "Ambiguous visitors get a short invisible check page. Fail-open: if it is inconclusive the visitor is allowed.",
  pow: "Ambiguous visitors solve a small proof-of-work in the background (about 0.3-1.5 s). It costs bots time and rate; solving it is not proof of a human.",
  interactive: "Proof of work first, then a short puzzle for visitors that are still ambiguous. Never shown on Permissive links.",
  captcha: "Ambiguous visitors go straight to your CAPTCHA provider's check. Without a provider it behaves like proof of work; on Permissive links it behaves like invisible.",
};
const SENSOR_MODES: { value: SensorMode; label: string; help: string }[] = [
  { value: "auto", label: "Auto", help: "Follows the protection mode: Strict and Balanced check every visitor, Permissive only checks uncertain ones." },
  { value: "always", label: "Always", help: "Every visitor without a valid clearance is checked by the browser sensor before the redirect." },
  { value: "adaptive", label: "Adaptive", help: "Only visitors the request analysis finds uncertain are sent to the sensor; the rest redirect immediately." },
  { value: "off", label: "Off", help: "No browser sensor. Classification uses the request alone (Milestone 1 behaviour)." },
];
const SENSOR_RESOLVED: Record<Mode, SensorMode> = { strict: "always", balanced: "always", permissive: "adaptive" };

const BOT_ACTIONS: { value: BotAction; label: string }[] = [
  { value: "decoy", label: "Decoy page (recommended)" },
  { value: "tarpit", label: "Tarpit (slow response)" },
  { value: "block", label: "Block with 403" },
  { value: "notfound", label: "Show a 404 page" },
];
const STATUSES: { value: LinkStatus; label: string }[] = [
  { value: "active", label: "Active" },
  { value: "paused", label: "Paused" },
  { value: "disabled", label: "Disabled" },
];
const PARAM_MODES: { value: ParamMode; label: string; help: string }[] = [
  { value: "destination_wins", label: "Destination wins (default)", help: "Parameters already in the destination URL, such as an affiliate ID, can never be overwritten by an incoming query string." },
  { value: "incoming_wins", label: "Incoming wins", help: "Incoming parameters replace destination parameters of the same name. Do not use this for affiliate IDs." },
  { value: "drop_incoming", label: "Drop incoming", help: "Incoming query parameters are ignored completely. The destination URL is used exactly as written." },
];

export function Section({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <CardHeader title={title} subtitle={description} />
      <div className="space-y-4 p-5">{children}</div>
    </Card>
  );
}

export function BasicsFields({ values, errors, onChange, creating, full, domains }: Props) {
  return (
    <>
      <Field label="Destination URL" error={errors.destinationUrl} hint="Where verified visitors are sent.">
        {(p) => <Input {...p} type="url" inputMode="url" placeholder="https://shop.example.com/product?aff=123" value={values.destinationUrl} onChange={(e) => onChange({ destinationUrl: e.target.value })} />}
      </Field>
      {creating && domains && domains.length > 0 && (
        <Field label="Domain" hint="The host the short link is served from.">
          {(p) => (
            <Select {...p} value={values.host} onChange={(e) => onChange({ host: e.target.value })}>
              <option value="">Default</option>
              {domains.map((d) => (
                <option key={d.id} value={d.host}>
                  {d.host}
                </option>
              ))}
            </Select>
          )}
        </Field>
      )}
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Title" hint="Only visible to you.">
          {(p) => <Input {...p} value={values.title} onChange={(e) => onChange({ title: e.target.value })} placeholder="Spring campaign" />}
        </Field>
        {creating ? (
          <Field label="Slug" error={errors.slug} hint="Optional. Generated when empty.">
            {(p) => <Input {...p} value={values.slug} onChange={(e) => onChange({ slug: e.target.value })} placeholder="spring-sale" autoComplete="off" />}
          </Field>
        ) : (
          full && (
            <Field label="Status">
              {(p) => (
                <Select {...p} value={values.status} onChange={(e) => onChange({ status: e.target.value as LinkStatus })}>
                  {STATUSES.map((s) => (
                    <option key={s.value} value={s.value}>
                      {s.label}
                    </option>
                  ))}
                  {values.status === "disabled_abuse" && <option value="disabled_abuse">Disabled (abuse)</option>}
                </Select>
              )}
            </Field>
          )
        )}
      </div>
      <Field label="Tags" hint="Comma separated.">
        {(p) => <Input {...p} value={values.tags} onChange={(e) => onChange({ tags: e.target.value })} placeholder="spring, meta-ads" />}
      </Field>
    </>
  );
}

export function ProtectionFields({ values, errors, onChange, full, captchaAvailable }: Props) {
  return (
    <>
      <div className="space-y-2">
        <span className="block text-[13px] font-medium text-fg">Protection mode</span>
        <Segmented label="Protection mode" value={values.mode} options={MODES} onChange={(mode) => onChange({ mode })} />
        <p className="text-xs text-muted">{MODE_HELP[values.mode]}</p>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Challenge type" hint={values.mode === "permissive" && values.challengeType === "interactive" ? "Permissive links never show the puzzle; the challenge behaves as invisible." : CHALLENGE_HELP[values.challengeType]}>
          {(p) => (
            <Select {...p} value={values.challengeType} onChange={(e) => onChange({ challengeType: e.target.value as ChallengeType })}>
              {CHALLENGES.map((c) => (
                <option key={c.value} value={c.value} disabled={c.value === "captcha" && captchaAvailable === false && values.challengeType !== "captcha"}>
                  {c.label}
                  {c.value === "captcha" && captchaAvailable === false ? " (set a provider in Organisation settings)" : ""}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label="When a bot is detected" hint={values.botAction === "notfound" ? "Bots see the same response as a link that does not exist." : undefined}>
          {(p) => (
            <Select {...p} value={values.botAction} onChange={(e) => onChange({ botAction: e.target.value as BotAction })}>
              {BOT_ACTIONS.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </div>
      {values.challengeType === "interactive" && values.mode !== "permissive" && (
        <Alert tone="info">
          The puzzle is only shown when the edge also runs with <code className="font-mono">AB_INTERACTIVE_ENABLED=1</code>. Without it, interactive behaves like proof of work.
        </Alert>
      )}
      {values.challengeType === "captcha" && captchaAvailable === false && (
        <Alert tone="info">
          Your organisation has no CAPTCHA provider yet, so this link behaves like proof of work. Add one under Organisation settings.
        </Alert>
      )}
      {values.botAction === "block" && <Alert tone="warn">Returning 403 is not recommended for marketing links. Visitors and ad reviewers see an error page. Prefer a decoy page.</Alert>}
      <div className="space-y-2" data-testid="sensor-section">
        <span className="block text-[13px] font-medium text-fg">Sensor</span>
        <Segmented label="Sensor mode" value={values.sensor} options={SENSOR_MODES} onChange={(sensor) => onChange({ sensor })} />
        <p className="text-xs text-muted">
          {SENSOR_MODES.find((o) => o.value === values.sensor)?.help}
          {values.sensor === "auto" && values.challengeType !== "none" && ` Currently resolves to ${SENSOR_RESOLVED[values.mode]}.`}
        </p>
        {values.challengeType === "none" && (
          <Alert tone="info">Challenge type &ldquo;None&rdquo; turns the sensor off for this link, whatever is selected here.</Alert>
        )}
      </div>
      <Field label="Decoy URL" error={errors.decoyUrl} hint="Bots are sent here. Falls back to the domain, organisation and platform default when empty.">
        {(p) => <Input {...p} type="url" inputMode="url" placeholder="https://example.com/" value={values.decoyUrl} onChange={(e) => onChange({ decoyUrl: e.target.value })} />}
      </Field>
      {full && <OverridesEditor value={values} onChange={onChange} />}
      {full && errors.overrides && (
        <p role="alert" className="text-xs text-danger">
          {errors.overrides}
        </p>
      )}
    </>
  );
}

export function GeoFields({ values, errors, onChange }: Props) {
  return (
    <>
      <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-fg">
        <input type="checkbox" className="h-4 w-4 accent-[var(--accent)]" checked={values.geoEnabled} onChange={(e) => onChange({ geoEnabled: e.target.checked })} />
        Restrict by country
      </label>
      {values.geoEnabled && (
        <div className="grid gap-4 md:grid-cols-[12rem_1fr]">
          <Field label="Mode">
            {(p) => (
              <Select {...p} value={values.geoMode} onChange={(e) => onChange({ geoMode: e.target.value as "allow" | "deny" })}>
                <option value="allow">Only allow</option>
                <option value="deny">Deny</option>
              </Select>
            )}
          </Field>
          <Field label="Countries" error={errors.geoCountries}>
            {(p) => <CountrySelect id={p.id} label="Geo-fence countries" invalid={!!errors.geoCountries} value={values.geoCountries} onChange={(geoCountries) => onChange({ geoCountries })} />}
          </Field>
        </div>
      )}
      <p className="text-xs text-muted">Visitors outside the fence are sent to the fallback URL, or to the decoy when none is set.</p>
    </>
  );
}

export function LimitFields({ values, errors, onChange }: Props) {
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <Field label="Expires at" error={errors.expiresAt} hint="Empty means never.">
        {(p) => <Input {...p} type="datetime-local" value={values.expiresAt} onChange={(e) => onChange({ expiresAt: e.target.value })} />}
      </Field>
      <Field label="Click cap" error={errors.clickCap} hint="Stops redirecting after this many clicks. Empty means no cap.">
        {(p) => <Input {...p} type="number" min={1} step={1} inputMode="numeric" value={values.clickCap} onChange={(e) => onChange({ clickCap: e.target.value })} />}
      </Field>
    </div>
  );
}

export function ParamFields({ values, errors, onChange }: Props) {
  const mode = PARAM_MODES.find((m) => m.value === values.paramMode);
  const setPair = (i: number, k: "key" | "value", v: string) =>
    onChange({ appendParams: values.appendParams.map((p, j) => (j === i ? { ...p, [k]: v } : p)) });
  return (
    <>
      <Field label="Incoming parameter handling">
        {(p) => (
          <Select {...p} value={values.paramMode} onChange={(e) => onChange({ paramMode: e.target.value as ParamMode })}>
            {PARAM_MODES.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <p className="rounded-md bg-surface2 px-3 py-2 text-xs text-fg2">{mode?.help} Affiliate-ID protection: keep this on destination wins so a visitor or crawler can never swap the ID in your destination.</p>
      <div className="space-y-2">
        <span className="block text-[13px] font-medium text-fg">Append parameters</span>
        {values.appendParams.map((p, i) => (
          <div key={i} className="flex items-center gap-2">
            <Input aria-label={`Parameter ${i + 1} name`} placeholder="utm_source" value={p.key} onChange={(e) => setPair(i, "key", e.target.value)} />
            <Input aria-label={`Parameter ${i + 1} value`} placeholder="ab" value={p.value} onChange={(e) => setPair(i, "value", e.target.value)} />
            <Button size="sm" variant="ghost" aria-label={`Remove parameter ${i + 1}`} onClick={() => onChange({ appendParams: values.appendParams.filter((_, j) => j !== i) })}>
              Remove
            </Button>
          </div>
        ))}
        {errors.appendParams && (
          <p role="alert" className="text-xs text-danger">
            {errors.appendParams}
          </p>
        )}
        <Button size="sm" onClick={() => onChange({ appendParams: [...values.appendParams, { key: "", value: "" }] })}>
          Add parameter
        </Button>
      </div>
    </>
  );
}

export function FallbackField({ values, errors, onChange }: Props) {
  return (
    <Field label="Fallback URL" error={errors.fallbackUrl} hint="Used when the link is paused, expired, capped or geo-fenced. Empty shows a neutral 404 page.">
      {(p) => <Input {...p} type="url" inputMode="url" placeholder="https://example.com/offer-ended" value={values.fallbackUrl} onChange={(e) => onChange({ fallbackUrl: e.target.value })} />}
    </Field>
  );
}

export { TargetingEditor };
