"use client";

import { useState, type FormEvent } from "react";
import { api, errorMessage, unwrap } from "@/lib/api";
import { Alert, Button, Field, Input, Segmented } from "./ui";

/** Manual ground-truth label for one request (POST /analytics/labels, member or higher). */
export function LabelControl({ requestId, canLabel = true }: { requestId: string; canLabel?: boolean }) {
  const [label, setLabel] = useState<"human" | "bot">("human");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<"human" | "bot" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    setBusy(true);
    setError(null);
    setSaved(null);
    try {
      const res = await unwrap(api.POST("/analytics/labels", { body: { requestId, label, source: "manual", ...(note.trim() ? { note: note.trim() } : {}) } }));
      setSaved(res?.label ?? label);
      setNote("");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3" aria-label="Label this request" data-testid="label-control">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">Label</h3>
      {!canLabel ? (
        <p className="text-sm text-muted">Viewers cannot label decisions. Ask a member or admin.</p>
      ) : (
        <>
          <p className="text-xs text-muted">Record the ground truth for this request. Labels feed detection tuning; they do not change past decisions.</p>
          <Segmented
            label="Ground truth"
            value={label}
            options={[
              { value: "human", label: "Human" },
              { value: "bot", label: "Bot" },
            ]}
            onChange={setLabel}
          />
          <Field label="Note (optional)">{(p) => <Input {...p} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why you are sure" />}</Field>
          {error && <Alert>{error}</Alert>}
          {saved && (
            <p role="status" className="text-sm text-human">
              Labelled as {saved === "bot" ? "Bot" : "Human"}.
            </p>
          )}
          <Button type="submit" variant="primary" size="sm" disabled={busy}>
            {busy ? "Saving" : "Save label"}
          </Button>
        </>
      )}
    </form>
  );
}
