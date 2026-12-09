"use client";

import { CaptchaSettings } from "@/components/CaptchaSettings";
import { PoolingSettings } from "@/components/PoolingSettings";
import { ErrorState, PageHeader, Skeleton } from "@/components/ui";
import { api, unwrap } from "@/lib/api";
import { isAdmin, useSession } from "@/lib/session";
import type { CaptchaUpdate, PoolingMode } from "@/lib/types";
import { useAsync } from "@/lib/useAsync";

export default function OrganisationSettingsPage() {
  const me = useSession();
  const state = useAsync(() => unwrap(api.GET("/org")), []);

  async function save(pooling: PoolingMode) {
    await unwrap(api.PATCH("/org", { body: { pooling } }));
    state.reload();
  }

  async function saveCaptcha(captcha: CaptchaUpdate) {
    await unwrap(api.PATCH("/org", { body: { captcha } }));
    state.reload();
  }

  return (
    <>
      <PageHeader title="Organisation" description="Settings that apply to every link of your organisation." />
      <div className="max-w-3xl space-y-6">
        {state.loading && !state.data && <Skeleton className="h-64 w-full" />}
        {state.error && <ErrorState message={state.error} onRetry={state.reload} />}
        {state.data && <PoolingSettings value={state.data.pooling} canEdit={isAdmin(me.role)} onSave={save} />}
        {state.data && <CaptchaSettings key={JSON.stringify(state.data.captcha)} value={state.data.captcha} canEdit={isAdmin(me.role)} onSave={saveCaptcha} />}
      </div>
    </>
  );
}
