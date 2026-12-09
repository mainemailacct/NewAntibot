"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { AnalyticsPanel } from "@/components/AnalyticsPanel";
import { CopyButton } from "@/components/CopyButton";
import { DecisionLog } from "@/components/DecisionLog";
import { BasicsFields, FallbackField, GeoFields, LimitFields, ParamFields, ProtectionFields, Section, TargetingEditor } from "@/components/LinkFormSections";
import { CanaryField, TrackingFields } from "@/components/TrackingFields";
import { LinkConversions } from "@/components/LinkConversions";
import { RangePicker } from "@/components/RangePicker";
import { Alert, Badge, Button, Card, CardHeader, ErrorState, PageHeader, Skeleton } from "@/components/ui";
import { api, errorMessage, isApiError, unwrap } from "@/lib/api";
import { formatCount, titleCase } from "@/lib/format";
import { fromLink, toPayload, validateLinkForm, type FormErrors, type LinkFormValues } from "@/lib/linkForm";
import { presetRange, type TimeRange } from "@/lib/ranges";
import type { Link as LinkT } from "@/lib/types";
import { useAsync } from "@/lib/useAsync";
import { useCaptchaAvailable } from "@/lib/useCaptchaAvailable";

export default function LinkDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const state = useAsync(() => unwrap(api.GET("/links/{id}", { params: { path: { id } } })), [id]);
  const [link, setLink] = useState<LinkT | null>(null);
  const [values, setValues] = useState<LinkFormValues | null>(null);
  const [errors, setErrors] = useState<FormErrors>({});
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [range, setRange] = useState<TimeRange>(() => presetRange("7d"));
  const [confirmDelete, setConfirmDelete] = useState(false);
  // Hooks stay above the early returns below (rules of hooks; React #310 otherwise).
  const captchaAvailable = useCaptchaAvailable();

  useEffect(() => {
    if (state.data) {
      setLink(state.data);
      setValues(fromLink(state.data));
    }
  }, [state.data]);

  if (state.error && !link) {
    return (
      <Card>
        <ErrorState message={state.error} onRetry={state.reload} />
      </Card>
    );
  }
  if (!link || !values) {
    return (
      <div className="space-y-4" aria-busy="true">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-64 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  const dirty = JSON.stringify(values) !== JSON.stringify(fromLink(link));
  const patch = (p: Partial<LinkFormValues>) => {
    setSaved(false);
    setValues((v) => (v ? { ...v, ...p } : v));
  };
  const shared ={ values, errors, onChange: patch, full: true };
  const protectionShared = { ...shared, captchaAvailable };

  async function save() {
    if (!values || !link) return;
    const e = validateLinkForm(values, { creating: false });
    setErrors(e);
    setFormError(null);
    if (Object.keys(e).length > 0) {
      setFormError("Fix the highlighted fields before saving.");
      return;
    }
    setSaving(true);
    try {
      const updated = await unwrap(api.PATCH("/links/{id}", { params: { path: { id: link.id } }, body: toPayload(values) }));
      setLink(updated);
      setValues(fromLink(updated));
      setSaved(true);
    } catch (err) {
      if (isApiError(err) && err.status === 422) setErrors(err.code === "unknown_signal" ? { overrides: err.message } : { destinationUrl: err.message });
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  async function remove() {
    if (!link) return;
    try {
      await unwrap(api.DELETE("/links/{id}", { params: { path: { id: link.id } } }));
      router.replace("/links");
    } catch (err) {
      setFormError(errorMessage(err));
      setConfirmDelete(false);
    }
  }

  const qr = (format: "png" | "svg", size = 256) => `/api/links/${link.id}/qr?format=${format}&size=${size}`;

  return (
    <>
      <nav aria-label="Breadcrumb" className="mb-3 text-sm text-muted">
        <Link href="/links" className="hover:text-fg hover:underline">
          Links
        </Link>{" "}
        <span aria-hidden>/</span> <span className="text-fg">/{link.slug}</span>
      </nav>
      <PageHeader
        title={link.title || `/${link.slug}`}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[13px] text-fg2">{link.shortUrl}</span>
            <CopyButton text={link.shortUrl} />
            <Badge color={link.status === "active" ? "var(--c-human)" : link.status === "disabled_abuse" ? "var(--c-bot)" : "var(--c-challenged)"}>{titleCase(link.status)}</Badge>
            <span className="tnum text-xs">{formatCount(link.clickCount)} clicks</span>
          </span>
        }
        actions={
          <>
            {saved && <span role="status" className="text-sm text-human">Saved</span>}
            <Button variant="primary" onClick={save} disabled={saving || !dirty}>
              {saving ? "Saving" : "Save changes"}
            </Button>
          </>
        }
      />

      {link.status === "disabled_abuse" && <div className="mb-4"><Alert tone="warn">This link was disabled after an abuse report and cannot be re-activated here.</Alert></div>}
      {formError && <div className="mb-4"><Alert>{formError}</Alert></div>}

      <div className="grid gap-6 lg:grid-cols-[1fr_18rem]">
        <div className="space-y-6">
          <Section title="Destination">
            <BasicsFields {...shared} />
          </Section>
          <Section title="Protection" description="How visitors are classified and what each class sees.">
            <ProtectionFields {...protectionShared} />
          </Section>
          <Section title="Tracking" description="Click id on the redirect and the landing-page beacon. Conversions are matched to clicks through the click id.">
            <TrackingFields {...shared} shortUrl={link.shortUrl} />
          </Section>
          <Section title="Canary" description="Use the link as a trap for bots that follow every link.">
            <CanaryField values={values} onChange={patch} />
          </Section>
          <Section title="Targeting rules" description="Send visitors to different destinations by country, device or OS. The first matching rule wins.">
            <TargetingEditor value={values.targeting} onChange={(targeting) => patch({ targeting })} />
            {errors.targeting && <p role="alert" className="text-xs text-danger">{errors.targeting}</p>}
          </Section>
          <Section title="Geo-fence">
            <GeoFields {...shared} />
          </Section>
          <Section title="Expiry and click cap">
            <LimitFields {...shared} />
          </Section>
          <Section title="URL parameters">
            <ParamFields {...shared} />
          </Section>
          <Section title="Fallback">
            <FallbackField {...shared} />
          </Section>
          <Card>
            <CardHeader title="Delete link" subtitle="Removes the link and stops it redirecting immediately. Analytics history is kept." />
            <div className="p-5">
              {confirmDelete ? (
                <div className="flex items-center gap-2">
                  <Button variant="danger" onClick={remove}>Confirm delete</Button>
                  <Button onClick={() => setConfirmDelete(false)}>Cancel</Button>
                </div>
              ) : (
                <Button variant="danger" onClick={() => setConfirmDelete(true)}>Delete link</Button>
              )}
            </div>
          </Card>
        </div>

        <aside className="space-y-6 lg:sticky lg:top-20 lg:self-start">
          <Card>
            <CardHeader title="QR code" />
            <div className="flex flex-col items-center gap-4 p-5">
              <img src={qr("png")} alt={`QR code for ${link.shortUrl}`} width={192} height={192} className="rounded-md border border-line bg-white p-2" />
              <div className="flex gap-2">
                <a href={qr("png", 1024)} download={`${link.slug}.png`} className="inline-flex h-8 items-center rounded-md border border-linestrong px-2.5 text-[13px] font-medium hover:bg-surface2">
                  PNG
                </a>
                <a href={qr("svg", 1024)} download={`${link.slug}.svg`} className="inline-flex h-8 items-center rounded-md border border-linestrong px-2.5 text-[13px] font-medium hover:bg-surface2">
                  SVG
                </a>
              </div>
            </div>
          </Card>
        </aside>
      </div>

      <div className="mt-10 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-lg font-semibold tracking-tight">Link analytics</h2>
          <RangePicker value={range} onChange={setRange} />
        </div>
        <AnalyticsPanel range={range} linkId={link.id} compact />
        <LinkConversions linkId={link.id} range={range} />
        <DecisionLog linkId={link.id} />
      </div>
    </>
  );
}
