"use client";

import { useState, type FormEvent } from "react";
import { validateChannel, type ChannelErrors, type ChannelFormValues } from "@/lib/alerts";
import { errorMessage } from "@/lib/api";
import { Alert, Button, Checkbox, Field, Input, Select } from "./ui";

/** Create / edit form of an alert channel. When editing, secret and token inputs are optional (empty keeps the stored value). */
export function AlertChannelForm({
  initial,
  editing,
  secretSet,
  onSubmit,
  onCancel,
}: {
  initial: ChannelFormValues;
  editing?: boolean;
  secretSet?: boolean;
  onSubmit: (v: ChannelFormValues) => Promise<void>;
  onCancel: () => void;
}) {
  const [v, setV] = useState<ChannelFormValues>(initial);
  const [errors, setErrors] = useState<ChannelErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const e = validateChannel(v, { creating: !editing });
    setErrors(e);
    setFormError(null);
    if (Object.keys(e).length > 0) return;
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
    <form onSubmit={submit} noValidate className="space-y-4" aria-label={editing ? "Edit alert channel" : "New alert channel"}>
      {formError && <Alert>{formError}</Alert>}
      <Field label="Type">
        {(p) => (
          <Select {...p} value={v.type} disabled={editing} onChange={(e) => { setV({ ...v, type: e.target.value as ChannelFormValues["type"] }); setErrors({}); }}>
            <option value="webhook">Webhook</option>
            <option value="telegram">Telegram</option>
          </Select>
        )}
      </Field>
      <Field label="Name" error={errors.name}>
        {(p) => <Input {...p} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder={v.type === "webhook" ? "Ops webhook" : "On-call Telegram"} autoComplete="off" />}
      </Field>
      {v.type === "webhook" ? (
        <>
          <Field label="Webhook URL" error={errors.url} hint="HTTPS only. Alerts are sent as signed JSON POST requests.">
            {(p) => <Input {...p} type="url" inputMode="url" value={v.url} onChange={(e) => setV({ ...v, url: e.target.value })} placeholder="https://hooks.example.com/antibot" autoComplete="off" />}
          </Field>
          <Field
            label="Signing secret"
            error={errors.secret}
            hint={
              editing && secretSet
                ? "A secret is stored. Leave empty to keep it, or enter a new one (at least 16 characters) to replace it."
                : "At least 16 characters. Leave empty to generate one; it is shown once after saving. Each delivery carries an X-Antibot-Signature header you verify with it."
            }
          >
            {(p) => <Input {...p} type="password" value={v.secret} onChange={(e) => setV({ ...v, secret: e.target.value })} autoComplete="new-password" spellCheck={false} />}
          </Field>
        </>
      ) : (
        <>
          <Field
            label="Bot token"
            error={errors.botToken}
            hint={editing && secretSet ? "A token is stored. Leave empty to keep it." : "Create a bot with @BotFather and paste its token. It is stored encrypted and never shown again."}
          >
            {(p) => <Input {...p} type="password" value={v.botToken} onChange={(e) => setV({ ...v, botToken: e.target.value })} autoComplete="new-password" spellCheck={false} />}
          </Field>
          <Field label="Chat id" error={errors.chatId} hint="The chat, group or channel that receives alerts. Add the bot to it first.">
            {(p) => <Input {...p} value={v.chatId} onChange={(e) => setV({ ...v, chatId: e.target.value })} placeholder="-1001234567890" autoComplete="off" />}
          </Field>
        </>
      )}
      <Checkbox label="Channel enabled" checked={v.enabled} onChange={(e) => setV({ ...v, enabled: e.target.checked })} />
      <div className="flex justify-end gap-2 pt-2">
        <Button onClick={onCancel}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? "Saving" : editing ? "Save channel" : "Add channel"}
        </Button>
      </div>
    </form>
  );
}
