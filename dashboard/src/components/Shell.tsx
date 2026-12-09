"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { api, isApiError, toApiError, unwrap } from "@/lib/api";
import { SessionContext, isAdmin, isPlatformAdmin } from "@/lib/session";
import type { Me } from "@/lib/types";
import { Footer } from "./Footer";
import { ThemeToggle } from "./ThemeToggle";
import { Button, Skeleton, cx } from "./ui";

const NAV: { href: string; label: string; admin?: boolean; platform?: boolean }[] = [
  { href: "/", label: "Overview" },
  { href: "/links", label: "Links" },
  { href: "/signals", label: "Signals" },
  { href: "/conversions", label: "Conversions" },
  { href: "/credential-abuse", label: "Credential abuse" },
  { href: "/alerts", label: "Alerts" },
  { href: "/whitelist", label: "Whitelist" },
  { href: "/domains", label: "Domains" },
  { href: "/abuse", label: "Abuse", admin: true },
  { href: "/admin/abuse", label: "Platform abuse", platform: true },
  { href: "/admin/models", label: "Models", platform: true },
];

const ACCOUNT = [
  { href: "/security", label: "Security" },
  { href: "/members", label: "Members", admin: true },
  { href: "/settings", label: "Organisation", admin: true },
  { href: "/api-keys", label: "API keys", admin: true },
];

export function Shell({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [me, setMe] = useState<Me | null>(null);
  const [failed, setFailed] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    unwrap(api.GET("/auth/me"))
      .then((m) => !cancelled && setMe(m))
      .catch((e: unknown) => {
        if (cancelled) return;
        const err = isApiError(e) ? e : toApiError(0, undefined);
        if (err.status === 401) router.replace("/login");
        else setFailed(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, [router]);

  async function logout() {
    await api.POST("/auth/logout").catch(() => undefined);
    router.replace("/login");
  }

  if (failed) {
    return (
      <div className="flex min-h-screen items-center justify-center p-6" role="alert">
        <div className="max-w-sm text-center">
          <p className="font-medium text-danger">{failed}</p>
          <Button className="mt-4" onClick={() => location.reload()}>
            Reload
          </Button>
        </div>
      </div>
    );
  }
  if (!me) {
    return (
      <div className="mx-auto max-w-6xl space-y-4 p-8" aria-busy="true" aria-label="Loading">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }

  const items = NAV.filter((n) => (!n.admin || isAdmin(me.role)) && (!n.platform || isPlatformAdmin(me)));
  const account = ACCOUNT.filter((n) => !n.admin || isAdmin(me.role));
  return (
    <SessionContext.Provider value={me}>
      <div className="flex min-h-screen">
        <aside className="sticky top-0 flex h-screen w-60 flex-none flex-col border-r border-line bg-surface/95 backdrop-blur">
          <Link href="/" className="flex h-14 flex-none items-center gap-2 border-b border-line px-5 text-[15px] font-semibold tracking-tight">
            <span aria-hidden className="inline-block h-5 w-5 rounded-md bg-accent" />
            ANTIBOT
          </Link>
          <nav aria-label="Main" className="flex-1 overflow-y-auto px-3 py-4">
            <ul className="flex flex-col gap-1">
              {items.map((n) => {
                const active = n.href === "/" ? pathname === "/" : n.href === "/abuse" ? pathname === "/abuse" : pathname.startsWith(n.href);
                return (
                  <li key={n.href}>
                    <Link
                      href={n.href}
                      aria-current={active ? "page" : undefined}
                      className={cx(
                        "block rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                        active ? "bg-accentsoft text-fg" : "text-fg2 hover:bg-surface2",
                      )}
                    >
                      {n.label}
                    </Link>
                  </li>
                );
              })}
            </ul>
            <p className="mt-5 px-3 text-xs font-medium uppercase tracking-wide text-muted">Account</p>
            <ul className="mt-1 flex flex-col gap-1">
              {account.map((n) => (
                <li key={n.href}>
                  <Link
                    href={n.href}
                    aria-current={pathname.startsWith(n.href) ? "page" : undefined}
                    className={cx(
                      "block rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                      pathname.startsWith(n.href) ? "bg-accentsoft text-fg" : "text-fg2 hover:bg-surface2",
                    )}
                  >
                    {n.label}
                  </Link>
                </li>
              ))}
            </ul>
          </nav>
          <div className="flex-none border-t border-line p-3">
            <div className="flex items-center justify-between gap-2 px-1">
              <span className="truncate text-xs text-muted" title={`${me.user.name} / ${me.org.name}`}>
                {me.user.name} <span aria-hidden>/</span> {me.org.name}
              </span>
              <ThemeToggle />
            </div>
            <Button variant="ghost" size="sm" className="mt-2 w-full justify-center" onClick={logout}>
              Sign out
            </Button>
          </div>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <main className="mx-auto w-full max-w-[1280px] flex-1 px-6 py-8">{children}</main>
          <Footer />
        </div>
      </div>
    </SessionContext.Provider>
  );
}
