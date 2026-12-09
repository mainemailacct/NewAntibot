import type { Metadata } from "next";
import { Suspense } from "react";
import { AcceptInviteForm } from "@/components/AcceptInviteForm";

export const metadata: Metadata = { title: "Accept invitation" };

export default function AcceptInvitePage() {
  return (
    <Suspense>
      <AcceptInviteForm />
    </Suspense>
  );
}
