"use client";

import { useRouter } from "next/navigation";
import { useRef, useState, type FormEvent } from "react";
import { api, isApiError, unwrap, errorMessage } from "@/lib/api";
import { defaultChallengeFor, defaultValues, toCreatePayload, validateLinkForm, type FormErrors, type LinkFormValues } from "@/lib/linkForm";
import { Alert, Button, Dialog } from "./ui";
import { useCaptchaAvailable, useVerifiedDomains } from "@/lib/useCaptchaAvailable";
import { BasicsFields, ProtectionFields } from "./LinkFormSections";
import { CanaryField, TrackingFields } from "./TrackingFields";

export function CreateLinkDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const [values, setValues] = useState<LinkFormValues>(defaultValues);
  const [errors, setErrors] = useState<FormErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const captchaAvailable = useCaptchaAvailable();
  const domains = useVerifiedDomains();

  // The challenge type follows the mode (as the API defaults it) until the user picks one.
  const challengeTouched = useRef(false);
  const patch = (p: Partial<LinkFormValues>) => {
    if (p.challengeType !== undefined) challengeTouched.current = true;
    setValues((v) => {
      const next = { ...v, ...p };
      if (p.mode && p.challengeType === undefined && !challengeTouched.current) next.challengeType = defaultChallengeFor(p.mode);
      return next;
    });
  };

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const e = validateLinkForm(values, { creating: true });
    setErrors(e);
    setFormError(null);
    if (Object.keys(e).length > 0) return;
    setBusy(true);
    try {
      const link = await unwrap(api.POST("/links", { body: toCreatePayload(values) }));
      setValues(defaultValues);
      challengeTouched.current = false;
      onClose();
      router.push(`/links/${link.id}`);
    } catch (err) {
      if (isApiError(err) && err.status === 409) setErrors({ slug: "This slug is already taken" });
      else if (isApiError(err) && err.status === 422) setErrors({ destinationUrl: err.message });
      else setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onClose={onClose} title="Create link" wide>
      <form onSubmit={submit} noValidate className="space-y-4">
        {formError && <Alert>{formError}</Alert>}
        <BasicsFields values={values} errors={errors} onChange={patch} creating domains={domains} />
        <ProtectionFields values={values} errors={errors} onChange={patch} captchaAvailable={captchaAvailable} />
        <details className="rounded-md border border-line p-3">
          <summary className="cursor-pointer text-[13px] font-medium text-fg">Tracking and canary (optional)</summary>
          <div className="mt-3 space-y-4">
            <TrackingFields values={values} errors={errors} onChange={patch} />
            <CanaryField values={values} onChange={patch} />
          </div>
        </details>
        <div className="flex justify-end gap-2 pt-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Creating" : "Create link"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
