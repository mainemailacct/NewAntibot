"use client";

import { useState } from "react";
import { Alert, Button, Card, CardHeader, Checkbox, Field, Input, Select } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import type { CaptchaProvider, CaptchaSettings as CaptchaDto, CaptchaUpdate } from "@/lib/types";

export const CAPTCHA_PROVIDERS: { value: CaptchaProvider; label: string }[] = [
  { value: "none", label: "None (built-in challenges only)" },
  { value: "turnstile", label: "Cloudflare Turnstile" },
  { value: "hcaptcha", label: "hCaptcha" },
  { value: "recaptcha_v2", label: "Google reCAPTCHA v2 (checkbox)" },
  { value: "recaptcha_v3", label: "Google reCAPTCHA v3 (score)" },
];

/** What the provider receives, shown next to the selector (architecture 18.2). */
export function CaptchaPrivacyNotice() {
  return (
    <div data-testid="captcha-privacy" className="space-y-1 text-sm text-fg2">
      <p>
        An external CAPTCHA provider receives the visitor&apos;s IP address, browser data and its own cookies when the check is shown. The edge never sends the visitor&apos;s IP
        in the server-side verification.
      </p>
      <p>Mention the provider in your privacy notice and check whether you need consent; see the privacy notice template.</p>
    </div>
  );
}

export function CaptchaSettings({ value, canEdit, onSave }: { value: CaptchaDto; canEdit: boolean; onSave: (c: CaptchaUpdate) => Promise<void> }) {
  const [provider, setProvider] = useState<CaptchaProvider>(value.provider);
  const [siteKey, setSiteKey] = useState(value.siteKey ?? "");
  const [secret, setSecret] = useState("");
  const [minScore, setMinScore] = useState(String(value.minScore));
  const [interactive, setInteractive] = useState(value.useForInteractive);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const on = provider !== "none";
  const score = Number(minScore);
  const scoreBad = provider === "recaptcha_v3" && (minScore.trim() === "" || !(score >= 0 && score <= 1));
  const needSecret = on && secret === "" && !(value.secretSet && provider === value.provider);
  const invalid = on && (siteKey.trim() === "" || needSecret || scoreBad);

  async function save() {
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      const body: CaptchaUpdate = { provider, useForInteractive: interactive };
      if (on) {
        body.siteKey = siteKey.trim();
        if (secret !== "") body.secret = secret;
        if (provider === "recaptcha_v3") body.minScore = score;
      }
      await onSave(body);
      setSecret("");
      setSaved(true);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader title="External CAPTCHA" subtitle="Optional. Use a provider for links with the challenge type External CAPTCHA and as the interactive step." />
      <div className="space-y-4 p-4">
        <fieldset disabled={!canEdit || busy} className="space-y-4">
          <legend className="sr-only">External CAPTCHA provider</legend>
          <Field label="Provider">
            {(p) => (
              <Select {...p} value={provider} onChange={(e) => { setProvider(e.target.value as CaptchaProvider); setSaved(false); }}>
                {CAPTCHA_PROVIDERS.map((o) => (
                  <option key={o.value} value={o.value}>{o.label}</option>
                ))}
              </Select>
            )}
          </Field>
          {on && (
            <>
              <Field label="Site key">
                {(p) => <Input {...p} value={siteKey} autoComplete="off" onChange={(e) => setSiteKey(e.target.value)} />}
              </Field>
              <Field label="Secret key" hint={value.secretSet && provider === value.provider ? "A secret is stored. Leave empty to keep it. It is never shown again." : "Write-only: stored encrypted, never shown again."}>
                {(p) => <Input {...p} type="password" value={secret} autoComplete="new-password" onChange={(e) => setSecret(e.target.value)} placeholder={value.secretSet && provider === value.provider ? "Stored" : ""} />}
              </Field>
              {provider === "recaptcha_v3" && (
                <Field label="Minimum score (0 to 1)" error={scoreBad ? "Enter a number between 0 and 1" : null}>
                  {(p) => <Input {...p} inputMode="decimal" value={minScore} onChange={(e) => setMinScore(e.target.value)} />}
                </Field>
              )}
              <Checkbox label="Use it as the interactive step instead of the built-in puzzle" checked={interactive} onChange={(e) => setInteractive(e.target.checked)} />
            </>
          )}
        </fieldset>
        <CaptchaPrivacyNotice />
        {!canEdit && <Alert tone="info">Only owners and admins can change this setting.</Alert>}
        {error && <Alert>{error}</Alert>}
        {saved && <p role="status" className="text-sm text-fg2">Saved. The edge picks the new setting up within seconds.</p>}
        {canEdit && (
          <Button variant="primary" onClick={() => void save()} disabled={busy || invalid}>
            Save CAPTCHA setting
          </Button>
        )}
      </div>
    </Card>
  );
}
