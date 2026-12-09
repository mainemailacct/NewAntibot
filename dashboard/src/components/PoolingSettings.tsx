"use client";

import { useState } from "react";
import { Alert, Button, Card, CardHeader, Dialog } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import type { PoolingMode } from "@/lib/types";

export const POOLING_OPTIONS: { value: PoolingMode; label: string; help: string }[] = [
  {
    value: "consume",
    label: "Use the pool only (default)",
    help: "Your links benefit from signals other organisations contributed. Nothing about your traffic is shared.",
  },
  {
    value: "contribute",
    label: "Use the pool and contribute",
    help: "Also shares a one-way, keyed identifier of devices that were finally judged to be bots, so that everybody's protection improves.",
  },
  {
    value: "off",
    label: "Off",
    help: "Your links neither read from nor write to the pool.",
  },
];

/** What contributing shares, shown next to the selector and in the confirmation. */
export function PrivacyExplanation() {
  return (
    <div data-testid="pooling-privacy" className="space-y-2 text-sm text-fg2">
      <p>
        When you contribute, after a final <strong>bot</strong> verdict (or a trap hit) the edge publishes only keyed, irreversible identifiers of the IP address, the
        device and the device key, plus an anonymous organisation tag, a severity and a timestamp.
      </p>
      <ul className="list-disc space-y-1 pl-5">
        <li>No raw IP addresses, no IP hashes, no device hashes, no user agents, no URLs and no visitor data leave your installation.</li>
        <li>Mobile, shared (CGNAT), private and verified-agent addresses are never shared; neither are whitelisted visitors.</li>
        <li>A device only counts once at least three other organisations flagged it, and it only adds a modest risk score: it never blocks anyone on its own.</li>
        <li>Mention this in your privacy notice; see the privacy notice template.</li>
      </ul>
    </div>
  );
}

export function PoolingSettings({ value, canEdit, onSave }: { value: PoolingMode; canEdit: boolean; onSave: (mode: PoolingMode) => Promise<void> }) {
  const [choice, setChoice] = useState<PoolingMode>(value);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const dirty = choice !== value;

  async function commit() {
    setBusy(true);
    setError(null);
    try {
      await onSave(choice);
      setSaved(true);
      setConfirming(false);
    } catch (e) {
      setError(errorMessage(e));
      setConfirming(false);
    } finally {
      setBusy(false);
    }
  }

  function save() {
    setSaved(false);
    if (choice === "contribute" && value !== "contribute") setConfirming(true);
    else void commit();
  }

  return (
    <Card>
      <CardHeader title="Cross-site telemetry pooling" subtitle="Share and use bot reputation across organisations without sharing visitor data." />
      <div className="space-y-4 p-4">
        <fieldset disabled={!canEdit || busy} className="space-y-3">
          <legend className="sr-only">Pooling mode</legend>
          {POOLING_OPTIONS.map((o) => (
            <label key={o.value} className="flex cursor-pointer items-start gap-3 rounded-md border border-line p-3 has-[:checked]:border-accent">
              <input
                type="radio"
                name="pooling"
                value={o.value}
                checked={choice === o.value}
                onChange={() => {
                  setChoice(o.value);
                  setSaved(false);
                }}
                className="mt-1"
              />
              <span>
                <span className="block text-sm font-medium">{o.label}</span>
                <span className="block text-[13px] text-fg2">{o.help}</span>
              </span>
            </label>
          ))}
        </fieldset>
        <PrivacyExplanation />
        {!canEdit && <Alert tone="info">Only owners and admins can change this setting.</Alert>}
        {error && <Alert>{error}</Alert>}
        {saved && (
          <p role="status" className="text-sm text-fg2">
            Saved. The edge picks the new setting up within seconds.
          </p>
        )}
        {canEdit && (
          <Button variant="primary" onClick={save} disabled={!dirty || busy}>
            Save pooling setting
          </Button>
        )}
      </div>
      <Dialog open={confirming} onClose={() => setConfirming(false)} title="Contribute to the pool?">
        <div className="space-y-4">
          <PrivacyExplanation />
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setConfirming(false)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void commit()} disabled={busy}>
              Yes, contribute
            </Button>
          </div>
        </div>
      </Dialog>
    </Card>
  );
}
