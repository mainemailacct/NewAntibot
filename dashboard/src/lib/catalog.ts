"use client";

import { useEffect, useMemo, useState } from "react";
import { api, unwrap } from "./api";
import type { SignalDef } from "./types";

let cache: Promise<SignalDef[]> | null = null;

/** Fetches the signal catalogue once per page load (GET /signals). */
export function loadCatalog(): Promise<SignalDef[]> {
  if (!cache) {
    cache = unwrap(api.GET("/signals")).catch((e: unknown) => {
      cache = null;
      throw e;
    });
  }
  return cache;
}

/** Test hook: forget the cached catalogue. */
export function resetCatalogCache(): void {
  cache = null;
}

export interface CatalogState {
  defs: SignalDef[];
  byId: Map<string, SignalDef>;
  loading: boolean;
  error: boolean;
}

const EMPTY: SignalDef[] = [];

/** Signal catalogue as a hook; `byId` is empty until loaded, consumers must tolerate that. */
export function useCatalog(): CatalogState {
  const [defs, setDefs] = useState<SignalDef[]>(EMPTY);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  useEffect(() => {
    let live = true;
    loadCatalog()
      .then((d) => live && setDefs(d))
      .catch(() => live && setError(true))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, []);
  const byId = useMemo(() => new Map(defs.map((d) => [d.id, d])), [defs]);
  return { defs, byId, loading, error };
}
