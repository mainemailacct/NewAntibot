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
  const accountActive = account.some((n) => pathname.startsWith(n.href));
  return (
    <SessionContext.Provider value={me}>
      <div className="flex min-h-screen flex-col">
        <header className="sticky top-0 z-20 border-b border-line bg-surface/95 backdrop-blur">
          <div className="mx-auto flex h-14 max-w-[1280px] items-center gap-6 px-6">
            <Link href="/" className="flex items-center gap-2 text-[15px] font-semibold tracking-tight">
              <span aria-hidden className="inline-block h-5 w-5 rounded-md bg-accent" />
              ANTIBOT
            </Link>
            <nav aria-label="Main" className="flex flex-1 items-center gap-1 overflow-x-auto whitespace-nowrap">
              {items.map((n) => {
                const active = n.href === "/" ? pathname === "/" : n.href === "/abuse" ? pathname === "/abuse" : pathname.startsWith(n.href);
                return (
                  <Link
                    key={n.href}
                    href={n.href}
                    aria-current={active ? "page" : undefined}
                    className={cx(
                      "rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                      active ? "bg-accentsoft text-fg" : "text-fg2 hover:bg-surface2",
                    )}
                  >
                    {n.label}
                  </Link>
                );
              })}
            </nav>
            <details key={pathname} className="group relative">
              <summary
                className={cx(
                  "cursor-pointer list-none rounded-md px-3 py-1.5 text-sm font-medium transition-colors hover:bg-surface2 [&::-webkit-details-marker]:hidden",
                  accountActive ? "bg-accentsoft text-fg" : "text-fg2",
                )}
              >
                Account <span aria-hidden>&#9662;</span>
              </summary>
              <ul className="absolute right-0 z-30 mt-1 w-44 rounded-md border border-line bg-surface p-1 shadow-lg" aria-label="Account menu">
                {account.map((n) => (
                  <li key={n.href}>
                    <Link href={n.href} aria-current={pathname.startsWith(n.href) ? "page" : undefined} className="block rounded px-3 py-1.5 text-sm text-fg2 hover:bg-surface2">
                      {n.label}
                    </Link>
                  </li>
                ))}
              </ul>
            </details>
            <div className="flex items-center gap-2">
              <span className="hidden text-xs text-muted md:inline">
                {me.user.name} <span aria-hidden>/</span> {me.org.name}
              </span>
              <ThemeToggle />
              <Button variant="ghost" size="sm" onClick={logout}>
                Sign out
              </Button>
            </div>
          </div>
        </header>
        <main className="mx-auto w-full max-w-[1280px] flex-1 px-6 py-8">{children}</main>
        <Footer />
      </div>
    </SessionContext.Provider>
  );
}
