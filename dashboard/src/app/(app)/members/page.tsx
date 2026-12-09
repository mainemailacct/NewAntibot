"use client";

import { useState, type FormEvent } from "react";
import { CopyButton } from "@/components/CopyButton";
import { Alert, Badge, Button, Card, Dialog, EmptyState, ErrorState, Field, Input, PageHeader, Select, Skeleton, Table, td, th } from "@/components/ui";
import { api, errorMessage, unwrap } from "@/lib/api";
import { formatDate, titleCase } from "@/lib/format";
import { canManageRole, isAdmin, useSession } from "@/lib/session";
import type { Member, Role } from "@/lib/types";
import { useAsync } from "@/lib/useAsync";

const ROLES: Role[] = ["owner", "admin", "member", "viewer"];
const ROLE_HELP: Record<Role, string> = {
  owner: "Full control, including other admins and owners",
  admin: "Manage members, API keys, domains and whitelist",
  member: "Create and edit links, label decisions",
  viewer: "Read-only access to analytics",
};

export default function MembersPage() {
  const me = useSession();
  const admin = isAdmin(me.role);
  const state = useAsync(() => (admin ? unwrap(api.GET("/org/members", { params: { query: { limit: 200 } } })) : Promise.resolve(null)), [admin]);
  const [inviting, setInviting] = useState(false);
  const [invite, setInvite] = useState<{ url: string; email: string } | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  if (!admin) {
    return (
      <>
        <PageHeader title="Members" />
        <Card>
          <EmptyState title="Owners and admins only" description={`You are signed in as ${me.role}. Ask an owner or admin to manage the team.`} />
        </Card>
      </>
    );
  }

  async function changeRole(m: Member, role: Role) {
    setActionError(null);
    try {
      await unwrap(api.PATCH("/org/members/{userId}", { params: { path: { userId: m.userId } }, body: { role } }));
      state.reload();
    } catch (e) {
      setActionError(errorMessage(e));
    }
  }
  async function remove(m: Member) {
    setActionError(null);
    try {
      await unwrap(api.DELETE("/org/members/{userId}", { params: { path: { userId: m.userId } } }));
      setRemoving(null);
      state.reload();
    } catch (e) {
      setActionError(errorMessage(e));
      setRemoving(null);
    }
  }

  const items = state.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Members"
        description={`People in ${me.org.name}. Invitations are single-use links valid for 72 hours; no e-mail is sent.`}
        actions={
          <Button variant="primary" onClick={() => setInviting(true)}>
            Invite member
          </Button>
        }
      />
      {actionError && (
        <div className="mb-4">
          <Alert>{actionError}</Alert>
        </div>
      )}
      <Card>
        {state.error && !state.data ? (
          <ErrorState message={state.error} onRetry={state.reload} />
        ) : state.loading && !state.data ? (
          <div className="space-y-2 p-5">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : items.length === 0 ? (
          <EmptyState title="No members" />
        ) : (
          <Table caption="Organisation members">
            <thead>
              <tr>
                <th className={th}>Member</th>
                <th className={th}>Role</th>
                <th className={th}>Status</th>
                <th className={th}>Added</th>
                <th className={th}>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((m) => {
                const self = m.userId === me.user.id;
                const manageable = !self && canManageRole(me.role, m.role);
                return (
                  <tr key={m.userId}>
                    <td className={td}>
                      <div className="font-medium">
                        {m.name} {self && <span className="text-xs font-normal text-muted">(you)</span>}
                      </div>
                      <div className="text-xs text-muted">{m.email}</div>
                    </td>
                    <td className={td}>
                      {manageable ? (
                        <div className="w-32">
                          <Select aria-label={`Role of ${m.name}`} value={m.role} onChange={(e) => changeRole(m, e.target.value as Role)} className="h-8 text-[13px]">
                            {ROLES.filter((r) => r === m.role || canManageRole(me.role, r)).map((r) => (
                              <option key={r} value={r}>
                                {titleCase(r)}
                              </option>
                            ))}
                          </Select>
                        </div>
                      ) : (
                        <Badge>{titleCase(m.role)}</Badge>
                      )}
                    </td>
                    <td className={td}>
                      <Badge color={m.status === "active" ? "var(--c-human)" : "var(--c-challenged)"}>{m.status === "active" ? "Active" : "Invited"}</Badge>
                    </td>
                    <td className={`${td} tnum text-fg2`}>{formatDate(m.createdAt)}</td>
                    <td className={`${td} text-right`}>
                      {!manageable ? null : removing === m.userId ? (
                        <span className="inline-flex gap-2">
                          <Button size="sm" variant="danger" aria-label={`Confirm remove ${m.name}`} onClick={() => remove(m)}>
                            Confirm remove
                          </Button>
                          <Button size="sm" onClick={() => setRemoving(null)}>
                            Cancel
                          </Button>
                        </span>
                      ) : (
                        <Button size="sm" variant="danger" aria-label={`Remove ${m.name}`} onClick={() => setRemoving(m.userId)}>
                          Remove
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>

      <InviteDialog
        open={inviting}
        actor={me.role}
        onClose={() => setInviting(false)}
        onInvited={(url, email) => {
          setInviting(false);
          setInvite({ url, email });
          state.reload();
        }}
      />
      <Dialog open={invite !== null} onClose={() => setInvite(null)} title="Invitation link">
        {invite && (
          <div className="space-y-4" data-testid="invite-result">
            <Alert tone="warn">Send this link to {invite.email}. It is shown only once, works once and expires in 72 hours.</Alert>
            <code className="block break-all rounded-md bg-surface2 px-3 py-2 font-mono text-[13px] text-fg" data-testid="invite-url">
              {invite.url}
            </code>
            <div className="flex items-center justify-between">
              <CopyButton text={invite.url} label="Copy link" />
              <Button variant="primary" onClick={() => setInvite(null)}>
                Done
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </>
  );
}

function InviteDialog({ open, actor, onClose, onInvited }: { open: boolean; actor: Role; onClose: () => void; onInvited: (url: string, email: string) => void }) {
  const roles = ROLES.filter((r) => canManageRole(actor, r));
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("member");
  const [errors, setErrors] = useState<{ email?: string; name?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const e: typeof errors = {};
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) e.email = "Enter a valid email address";
    if (!name.trim()) e.name = "Required";
    setErrors(e);
    setFormError(null);
    if (Object.keys(e).length > 0) return;
    setBusy(true);
    try {
      const res = await unwrap(api.POST("/org/members", { body: { email: email.trim(), name: name.trim(), role } }));
      setEmail("");
      setName("");
      onInvited(res.inviteUrl, email.trim());
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onClose={onClose} title="Invite member">
      <form onSubmit={submit} noValidate className="space-y-4">
        {formError && <Alert>{formError}</Alert>}
        <Field label="Email" error={errors.email}>
          {(p) => <Input {...p} type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" />}
        </Field>
        <Field label="Name" error={errors.name}>
          {(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />}
        </Field>
        <Field label="Role" hint={ROLE_HELP[role]}>
          {(p) => (
            <Select {...p} value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {roles.map((r) => (
                <option key={r} value={r}>
                  {titleCase(r)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <div className="flex justify-end gap-2 pt-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Inviting" : "Create invitation"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
