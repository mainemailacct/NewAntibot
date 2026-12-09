"use client";

import { useEffect, useState, type FormEvent } from "react";
import { CopyButton } from "@/components/CopyButton";
import { RecoveryCodes } from "@/components/RecoveryCodes";
import { Alert, Button, Card, CardHeader, Field, Input, PageHeader } from "@/components/ui";
import { api, errorMessage, isApiError, unwrap } from "@/lib/api";
import { svgDataUri } from "@/lib/download";
import { useSession } from "@/lib/session";
import type { TotpSetup } from "@/lib/types";

type State = "unknown" | "off" | "enabled";

export default function SecurityPage() {
  const { user } = useSession();
  // `/auth/me` is the source of truth for the 2FA state (re-read here so it is current after enabling or disabling).
  const [state, setState] = useState<State>("unknown");
  const [loadError, setLoadError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    unwrap(api.GET("/auth/me"))
      .then((m) => live && setState(m.totpEnabled ? "enabled" : "off"))
      .catch((e: unknown) => live && setLoadError(errorMessage(e)));
    return () => {
      live = false;
    };
  }, [user.id]);

  return (
    <>
      <PageHeader title="Security" description="Protect your account with a second step at sign-in." />
      <div className="max-w-2xl space-y-6">
        {loadError && <Alert tone="warn">Could not read your two-step verification status ({loadError}). Both options are shown.</Alert>}
        {state === "enabled" && (
          <Alert tone="info">
            <span role="status">Two-step verification is on for {user.email}.</span>
          </Alert>
        )}
        {state !== "enabled" && <Enrol onEnabled={() => setState("enabled")} onAlreadyEnabled={() => setState("enabled")} />}
        {state !== "off" && <Disable known={state === "enabled"} onDisabled={() => setState("off")} />}
      </div>
    </>
  );
}

function Enrol({ onEnabled, onAlreadyEnabled }: { onEnabled: () => void; onAlreadyEnabled: () => void }) {
  const [setup, setSetup] = useState<TotpSetup | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function start() {
    setBusy(true);
    setError(null);
    try {
      setSetup(await unwrap(api.POST("/auth/totp/setup")));
    } catch (e) {
      if (isApiError(e) && e.status === 409) onAlreadyEnabled();
      else setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function enable(ev: FormEvent) {
    ev.preventDefault();
    if (!/^[0-9]{6}$/.test(code.trim())) return setError("Enter the 6-digit code from your authenticator app");
    setBusy(true);
    setError(null);
    try {
      const res = await unwrap(api.POST("/auth/totp/enable", { body: { code: code.trim() } }));
      setCodes(res.recoveryCodes);
      setSetup(null);
      setCode("");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card aria-label="Set up two-step verification">
      <CardHeader title="Authenticator app" subtitle="Time-based one-time codes (TOTP), compatible with any authenticator app." />
      <div className="space-y-4 p-5">
        {error && <Alert>{error}</Alert>}
        {codes ? (
          <RecoveryCodes codes={codes} onDone={() => { setCodes(null); onEnabled(); }} />
        ) : !setup ? (
          <>
            <p className="text-sm text-fg2">You will scan a QR code, confirm one code, and receive ten recovery codes.</p>
            <Button variant="primary" onClick={start} disabled={busy}>
              {busy ? "Preparing" : "Set up two-step verification"}
            </Button>
          </>
        ) : (
          <div className="grid gap-6 sm:grid-cols-[11rem_1fr]">
            <div>
              <img src={svgDataUri(setup.qrSvg)} alt="QR code to add ANTIBOT to your authenticator app" width={176} height={176} className="rounded-md border border-line bg-white p-2" />
            </div>
            <form onSubmit={enable} noValidate className="space-y-4">
              <ol className="list-decimal space-y-1 pl-5 text-sm text-fg2">
                <li>Scan the QR code with your authenticator app.</li>
                <li>Enter the 6-digit code it shows to confirm.</li>
              </ol>
              <div className="text-xs text-muted">
                Cannot scan? Enter this key manually:
                <div className="mt-1 flex flex-wrap items-center gap-2">
                  <code className="break-all rounded bg-surface2 px-2 py-1 font-mono text-[13px] text-fg" data-testid="totp-secret">
                    {setup.secret}
                  </code>
                  <CopyButton text={setup.secret} label="Copy key" />
                </div>
              </div>
              <Field label="Verification code">
                {(p) => <Input {...p} value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="123456" className="w-40 tnum tracking-[0.3em]" />}
              </Field>
              <div className="flex gap-2">
                <Button type="submit" variant="primary" disabled={busy}>
                  {busy ? "Verifying" : "Turn on"}
                </Button>
                <Button onClick={() => { setSetup(null); setCode(""); setError(null); }}>Cancel</Button>
              </div>
            </form>
          </div>
        )}
      </div>
    </Card>
  );
}

function Disable({ known, onDisabled }: { known: boolean; onDisabled: () => void }) {
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(known);
  useEffect(() => setOpen(known), [known]);

  async function disable(ev: FormEvent) {
    ev.preventDefault();
    const v = code.trim();
    if (recovery ? v.length === 0 : !/^[0-9]{6}$/.test(v)) return setError(recovery ? "Enter one of your recovery codes" : "Enter the 6-digit code from your authenticator app");
    setBusy(true);
    setError(null);
    try {
      await unwrap(api.POST("/auth/totp/disable", { body: recovery ? { recoveryCode: v } : { code: v } }));
      setCode("");
      onDisabled();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card aria-label="Turn off two-step verification">
      <CardHeader title="Turn off two-step verification" subtitle={known ? "Requires a current code or a recovery code." : "Already enabled? Turn it off with a current code."} />
      <div className="space-y-4 p-5">
        {!open ? (
          <Button onClick={() => setOpen(true)}>Turn off&hellip;</Button>
        ) : (
          <form onSubmit={disable} noValidate className="space-y-4">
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
                  maxLength={recovery ? 32 : 6}
                  placeholder={recovery ? "xxxx-xxxx-xxxx-xxxx" : "123456"}
                  className={recovery ? "w-72" : "w-40 tnum tracking-[0.3em]"}
                />
              )}
            </Field>
            <div className="flex items-center gap-4">
              <Button type="submit" variant="danger" disabled={busy}>
                {busy ? "Turning off" : "Turn off two-step verification"}
              </Button>
              <button type="button" className="text-sm font-medium text-accent hover:underline" onClick={() => { setRecovery(!recovery); setCode(""); setError(null); }}>
                {recovery ? "Use authenticator code" : "Use a recovery code"}
              </button>
            </div>
          </form>
        )}
      </div>
    </Card>
  );
}
