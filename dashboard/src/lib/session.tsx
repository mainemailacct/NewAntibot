"use client";

import { createContext, useContext } from "react";
import type { Me } from "./types";

export const SessionContext = createContext<Me | null>(null);

export function useSession(): Me {
  const me = useContext(SessionContext);
  if (!me) throw new Error("useSession must be used inside the authenticated shell");
  return me;
}

/** owner or admin of the organisation. */
export function isAdmin(role: Me["role"]): boolean {
  return role === "owner" || role === "admin";
}

/** member or higher: may change links and label decisions. */
export function canWrite(role: Me["role"]): boolean {
  return role !== "viewer";
}

/** Platform administrator (cross-organisation abuse triage). */
export function isPlatformAdmin(me: Pick<Me, "platformRole">): boolean {
  return me.platformRole === "admin";
}

const RANK: Record<Me["role"], number> = { viewer: 0, member: 1, admin: 2, owner: 3 };

/** RBAC matrix (api/README): only owners manage owner/admin roles; admins manage member/viewer. */
export function canManageRole(actor: Me["role"], target: Me["role"]): boolean {
  if (actor === "owner") return true;
  if (actor === "admin") return RANK[target] <= RANK.member;
  return false;
}
