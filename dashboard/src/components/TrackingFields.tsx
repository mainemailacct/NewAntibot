"use client";

import type { FormErrors, LinkFormValues } from "@/lib/linkForm";
import { BEACON_PRIVACY, beaconCsp, beaconSnippet, edgeOrigin } from "@/lib/tracking";
import { CopyButton } from "./CopyButton";
import { Alert, Checkbox, Field, Input } from "./ui";

interface Props {
  values: LinkFormValues;
  errors: FormErrors;
  onChange: (patch: Partial<LinkFormValues>) => void;
  /** Short URL of the link, used to derive the edge origin in the snippet (absent on create). */
  shortUrl?: string;
}

/** Canary toggle with its warning. */
export function CanaryField({ values, onChange }: Pick<Props, "values" | "onChange">) {
  return (
    <div className="space-y-2" data-testid="canary-section">
      <Checkbox label="Canary link" checked={values.canary} onChange={(e) => onChange({ canary: e.target.checked })} />
      <p className="ml-6 text-xs text-muted">A canary link is hidden on your own site (for example in an invisible element). Real visitors never see it, so bots that crawl every link reveal themselves.</p>
      {values.canary && (
        <Alert tone="warn">
          <strong>Every click on this link is treated as a bot.</strong> Do not use a canary link in campaigns, emails or anywhere a real person can click it. The visitor is sent to the decoy and the device is flagged.
        </Alert>
      )}
    </div>
  );
}

/** Click id and landing-page beacon, with the copyable snippet and the CSP the operator must allow. */
export function TrackingFields({ values, errors, onChange, shortUrl }: Props) {
  const origin = edgeOrigin(shortUrl);
  const snippet = beaconSnippet(origin, values.clickIdParam);
  const csp = beaconCsp(origin);
  const param = values.clickIdParam.trim() || "ab_cid";
  return (
    <div className="space-y-4" data-testid="tracking-section">
      <div className="space-y-1">
        <Checkbox label="Append a click id to the destination" checked={values.clickId} onChange={(e) => onChange({ clickId: e.target.checked })} />
        <p className="ml-6 text-xs text-muted">
          Redirects to the destination carry <code className="font-mono">{param}=&lt;click id&gt;</code> so conversions can be tied to the click. It is never added to decoy URLs.
        </p>
      </div>
      <Field label="Click id parameter name" error={errors.clickIdParam} hint="Lowercase letters, digits and underscore. Default ab_cid.">
        {(p) => <Input {...p} value={values.clickIdParam} onChange={(e) => onChange({ clickIdParam: e.target.value })} className="max-w-xs font-mono" autoComplete="off" spellCheck={false} />}
      </Field>
      <div className="space-y-1">
        <Checkbox label="Landing-page beacon" checked={values.beacon} onChange={(e) => onChange({ beacon: e.target.checked })} />
        <p className="ml-6 text-xs text-muted">Scores how the visitor behaves on your landing page after the redirect. It never changes a redirect; it feeds click-quality and the device history. The click id is added to the destination while the beacon is on.</p>
      </div>
      {values.beacon && (
        <div className="space-y-3 rounded-md bg-surface2 p-3" data-testid="beacon-help">
          <div>
            <p className="mb-1 text-[13px] font-medium text-fg">Add this to the landing page</p>
            <div className="flex items-start gap-2">
              <code className="block flex-1 break-all rounded-md border border-line bg-surface px-3 py-2 font-mono text-[12px] text-fg" data-testid="beacon-snippet">
                {snippet}
              </code>
              <CopyButton text={snippet} label="Copy snippet" />
            </div>
            {!shortUrl && <p className="mt-1 text-xs text-muted">Replace YOUR-EDGE-HOST with your edge host; it is filled in on the link page.</p>}
          </div>
          <div>
            <p className="mb-1 text-[13px] font-medium text-fg">Content-Security-Policy to allow</p>
            <div className="flex items-start gap-2">
              <code className="block flex-1 break-all rounded-md border border-line bg-surface px-3 py-2 font-mono text-[12px] text-fg" data-testid="beacon-csp">
                {csp}
              </code>
              <CopyButton text={csp} label="Copy CSP" />
            </div>
            <p className="mt-1 text-xs text-muted">Only needed if the landing page sets a CSP. The beacon also requires the page to be on the destination host.</p>
          </div>
          <p className="text-xs text-muted" data-testid="beacon-privacy">
            {BEACON_PRIVACY}
          </p>
        </div>
      )}
    </div>
  );
}
