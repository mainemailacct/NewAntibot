"use client";

import { useState, type FormEvent } from "react";
import { errorMessage } from "@/lib/api";
import { activationSummary, parseOrgs, validateActivation } from "@/lib/models";
import type { Model } from "@/lib/types";
import { Alert, Button, Dialog, Field, Segmented, Textarea } from "./ui";

/** Two-step activation: choose mode and organisations, then confirm. `onActivate` throws to show a server error. */
export function ModelActivateDialog({
  model,
  onClose,
  onActivate,
}: {
  model: Model | null;
  onClose: () => void;
  onActivate: (version: string, mode: "shadow" | "active", activeOrgs: string[] | undefined) => Promise<void>;
}) {
  return (
    <Dialog open={model !== null} onClose={onClose} title={model ? `Activate ${model.version}` : "Activate model"}>
      {model && <Inner model={model} onClose={onClose} onActivate={onActivate} />}
    </Dialog>
  );
}

function Inner({ model, onClose, onActivate }: { model: Model; onClose: () => void; onActivate: (v: string, m: "shadow" | "active", o: string[] | undefined) => Promise<void> }) {
  const [mode, setMode] = useState<"shadow" | "active">("shadow");
  const [orgs, setOrgs] = useState("");
  const [step, setStep] = useState<"form" | "confirm">("form");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const input = { mode, orgs };

  function next(ev: FormEvent) {
    ev.preventDefault();
    const e = validateActivation(input, { deployable: model.deployable ?? undefined });
    setError(e);
    if (!e) setStep("confirm");
  }
  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      const ids = parseOrgs(orgs).ids;
      await onActivate(model.version, mode, mode === "active" && ids.length > 0 ? ids : undefined);
    } catch (e) {
      setError(errorMessage(e));
      setStep("form");
    } finally {
      setBusy(false);
    }
  }

  if (step === "confirm") {
    return (
      <div className="space-y-4" data-testid="activate-confirm">
        <Alert tone="warn">
          <strong>Confirm activation.</strong> {activationSummary(model.version, input)} Edges pick the change up within seconds.
        </Alert>
        <div className="flex justify-end gap-2">
          <Button onClick={() => setStep("form")}>Back</Button>
          <Button variant="primary" disabled={busy} onClick={confirm}>
            {busy ? "Activating" : mode === "active" ? "Confirm: activate" : "Confirm: run in shadow"}
          </Button>
        </div>
      </div>
    );
  }
  return (
    <form onSubmit={next} noValidate className="space-y-4">
      {error && <Alert>{error}</Alert>}
      <div className="space-y-2">
        <span className="block text-[13px] font-medium text-fg">Mode</span>
        <Segmented
          label="Activation mode"
          value={mode}
          options={[
            { value: "shadow", label: "Shadow" },
            { value: "active", label: "Active" },
          ]}
          onChange={setMode}
        />
        <p className="text-xs text-muted">
          {mode === "shadow" ? "Shadow computes and logs the model score without changing any decision. Use it to compare against the rules first." : "Active adds the model's log-odds adjustment to the score of every decision."}
        </p>
      </div>
      {mode === "active" && (
        <Field label="Organisations" hint="Organisation ids separated by commas. Empty means every organisation; organisations not listed keep running the model in shadow.">
          {(p) => <Textarea {...p} rows={2} value={orgs} onChange={(e) => setOrgs(e.target.value)} placeholder="9b2f7d54-1c3e-4f6a-8a55-2f1d4b7c6e10" spellCheck={false} />}
        </Field>
      )}
      {model.deployable === false && <Alert tone="warn">This model is not deployable, so it can only be activated in shadow.</Alert>}
      <div className="flex justify-end gap-2 pt-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary">
          Continue
        </Button>
      </div>
    </form>
  );
}
