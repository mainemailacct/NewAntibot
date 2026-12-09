"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, isApiError, errorMessage, unwrap } from "@/lib/api";
import { AuthFrame } from "./AuthForm";
import { Alert, Button, Field, Input } from "./ui";

const BY_STATUS: Record<number, string> = {
  404: "This invitation link is not valid. Ask the person who invited you for a new one.",
  409: "This invitation has already been used. Sign in instead.",
  403: "This invitation has expired. Ask for a new one (links are valid for 72 hours).",
};

/** Accept an organisation invite: choose a name and password, then land in the dashboard. */
export function AcceptInviteForm() {
  const router = useRouter();
  const token = useSearchParams().get("token") ?? "";
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [errors, setErrors] = useState<{ name?: string; password?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const e: typeof errors = {};
    if (!name.trim()) e.name = "Required";
    if (password.length < 10) e.password = "Use at least 10 characters";
    setErrors(e);
    setFormError(null);
    if (Object.keys(e).length > 0) return;
    setBusy(true);
    try {
      await unwrap(api.POST("/auth/accept-invite", { body: { token, password, name: name.trim() } }));
      router.replace("/");
    } catch (err) {
      setFormError(isApiError(err) && BY_STATUS[err.status] ? BY_STATUS[err.status]! : errorMessage(err));
      setBusy(false);
    }
  }

  if (!token) {
    return (
      <AuthFrame>
        <h1 className="text-xl font-semibold tracking-tight">Invitation link incomplete</h1>
        <p className="mt-2 text-sm text-muted">This page needs the full link you were sent. Open it again from the original message.</p>
        <Link href="/login" className="mt-6 inline-block text-sm font-medium text-accent hover:underline">
          Go to sign in
        </Link>
      </AuthFrame>
    );
  }

  return (
    <AuthFrame>
      <h1 className="text-xl font-semibold tracking-tight">Join your team</h1>
      <p className="mt-1 text-sm text-muted">Choose your name and a password to accept the invitation.</p>
      <form onSubmit={submit} noValidate className="mt-6 space-y-4" aria-label="Accept invitation">
        {formError && <Alert>{formError}</Alert>}
        <Field label="Your name" error={errors.name}>
          {(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" />}
        </Field>
        <Field label="Password" error={errors.password} hint="At least 10 characters.">
          {(p) => <Input {...p} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />}
        </Field>
        <Button type="submit" variant="primary" className="w-full" disabled={busy}>
          {busy ? "Please wait" : "Accept invitation"}
        </Button>
      </form>
    </AuthFrame>
  );
}
