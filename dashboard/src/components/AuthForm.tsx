"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, errorMessage, unwrap } from "@/lib/api";
import { Footer } from "./Footer";
import { ThemeToggle } from "./ThemeToggle";
import { Alert, Button, Field, Input } from "./ui";

type Errors = Partial<Record<"email" | "password" | "name" | "orgName", string>>;

export function AuthForm({ mode }: { mode: "login" | "register" }) {
  const router = useRouter();
  const [v, setV] = useState({ email: "", password: "", name: "", orgName: "" });
  const [errors, setErrors] = useState<Errors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ticket, setTicket] = useState<string | null>(null);
  const reg = mode === "register";

  function validate(): Errors {
    const e: Errors = {};
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.email.trim())) e.email = "Enter a valid email address";
    if (reg ? v.password.length < 10 : v.password.length === 0) e.password = reg ? "Use at least 10 characters" : "Enter your password";
    if (reg && !v.name.trim()) e.name = "Required";
    if (reg && !v.orgName.trim()) e.orgName = "Required";
    return e;
  }

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const e = validate();
    setErrors(e);
    setFormError(null);
    if (Object.keys(e).length > 0) return;
    setBusy(true);
    try {
      if (reg) {
        await unwrap(api.POST("/auth/register", { body: { email: v.email.trim(), password: v.password, name: v.name.trim(), orgName: v.orgName.trim() } }));
      } else {
        const res = await unwrap(api.POST("/auth/login", { body: { email: v.email.trim(), password: v.password } }));
        if (res && "totpRequired" in res) {
          setTicket(res.loginTicket);
          setBusy(false);
          return;
        }
      }
      router.replace("/");
    } catch (err) {
      setFormError(errorMessage(err));
      setBusy(false);
    }
  }

  const set = (k: keyof typeof v) => (ev: React.ChangeEvent<HTMLInputElement>) => setV((p) => ({ ...p, [k]: ev.target.value }));

  if (ticket) return <TotpStep ticket={ticket} onBack={() => { setTicket(null); setV((p) => ({ ...p, password: "" })); }} />;

  return (
    <AuthFrame>
      <h1 className="text-xl font-semibold tracking-tight">{reg ? "Create your account" : "Sign in"}</h1>
      <p className="mt-1 text-sm text-muted">{reg ? "Set up an organisation and start protecting links." : "Welcome back. Enter your details to continue."}</p>
      <form onSubmit={submit} noValidate className="mt-6 space-y-4">
        {formError && <Alert>{formError}</Alert>}
        {reg && (
          <>
            <Field label="Your name" error={errors.name}>
              {(p) => <Input {...p} value={v.name} onChange={set("name")} autoComplete="name" />}
            </Field>
            <Field label="Organisation" error={errors.orgName}>
              {(p) => <Input {...p} value={v.orgName} onChange={set("orgName")} autoComplete="organization" />}
            </Field>
          </>
        )}
        <Field label="Email" error={errors.email}>
          {(p) => <Input {...p} type="email" value={v.email} onChange={set("email")} autoComplete="email" />}
        </Field>
        <Field label="Password" error={errors.password} hint={reg ? "At least 10 characters." : undefined}>
          {(p) => <Input {...p} type="password" value={v.password} onChange={set("password")} autoComplete={reg ? "new-password" : "current-password"} />}
        </Field>
        <Button type="submit" variant="primary" className="w-full" disabled={busy}>
          {busy ? "Please wait" : reg ? "Create account" : "Sign in"}
        </Button>
      </form>
      <p className="mt-6 text-sm text-muted">
        {reg ? "Already have an account? " : "New to ANTIBOT? "}
        <Link href={reg ? "/login" : "/register"} className="font-medium text-accent hover:underline">
          {reg ? "Sign in" : "Create an account"}
        </Link>
      </p>
    </AuthFrame>
  );
}

/** Page chrome shared by the sign-in, register, second-step and accept-invite screens. */
export function AuthFrame({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col">
      <div className="flex justify-end p-4">
        <ThemeToggle />
      </div>
      <main className="flex flex-1 items-center justify-center px-4 pb-16">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-2 text-lg font-semibold tracking-tight">
            <span aria-hidden className="inline-block h-6 w-6 rounded-md bg-accent" />
            ANTIBOT
          </div>
          {children}
        </div>
      </main>
      <Footer />
    </div>
  );
}

/** Second login step: authenticator code or a single-use recovery code. */
function TotpStep({ ticket, onBack }: { ticket: string; onBack: () => void }) {
  const router = useRouter();
  const [recovery, setRecovery] = useState(false);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const value = code.trim();
    if (recovery ? value.length === 0 : !/^[0-9]{6}$/.test(value)) {
      setError(recovery ? "Enter one of your recovery codes" : "Enter the 6-digit code from your authenticator app");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await unwrap(api.POST("/auth/login/totp", { body: recovery ? { loginTicket: ticket, recoveryCode: value } : { loginTicket: ticket, code: value } }));
      router.replace("/");
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <AuthFrame>
      <h1 className="text-xl font-semibold tracking-tight">Two-step verification</h1>
      <p className="mt-1 text-sm text-muted">{recovery ? "Enter a recovery code. Each code works once." : "Open your authenticator app and enter the current 6-digit code."}</p>
      <form onSubmit={submit} noValidate className="mt-6 space-y-4" aria-label="Two-step verification">
        {error && <Alert>{error}</Alert>}
        <Field label={recovery ? "Recovery code" : "Authentication code"}>
          {(p) => (
            <Input
              {...p}
              key={recovery ? "rc" : "code"}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              inputMode={recovery ? "text" : "numeric"}
              autoComplete="one-time-code"
              autoFocus
              maxLength={recovery ? 32 : 6}
              placeholder={recovery ? "xxxx-xxxx-xxxx-xxxx" : "123456"}
              className={recovery ? "" : "tnum tracking-[0.3em]"}
            />
          )}
        </Field>
        <Button type="submit" variant="primary" className="w-full" disabled={busy}>
          {busy ? "Verifying" : "Verify"}
        </Button>
      </form>
      <div className="mt-5 flex items-center justify-between text-sm">
        <button type="button" className="font-medium text-accent hover:underline" onClick={() => { setRecovery(!recovery); setCode(""); setError(null); }}>
          {recovery ? "Use authenticator code" : "Use a recovery code"}
        </button>
        <button type="button" className="text-muted hover:underline" onClick={onBack}>
          Back to sign in
        </button>
      </div>
    </AuthFrame>
  );
}
