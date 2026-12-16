"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { apiFetch, type SampleSummary } from "@/lib/api";
import { SEARCH_CAP } from "@/lib/sample-filters";

const REFRESH_MS = 60_000;

interface SampleWindowState {
  /** Latest samples, newest analysis first; null until the first load finishes. */
  samples: SampleSummary[] | null;
  error: string | null;
  /** A reload is running while older data is still shown. */
  refreshing: boolean;
}

/**
 * The most recently analyzed samples (GET /api/v1/search with no query, at most
 * 200 rows). Feeds the Overview list and charts; refreshes every minute and on
 * demand. While reloading, the previous rows stay on screen.
 */
export function useSampleWindow(limit = SEARCH_CAP) {
  const [state, setState] = useState<SampleWindowState>({ samples: null, error: null, refreshing: false });
  const controller = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    controller.current?.abort();
    const ctrl = new AbortController();
    controller.current = ctrl;
    setState((s) => ({ ...s, refreshing: true }));
    try {
      const rows = await apiFetch<SampleSummary[]>(`/api/v1/search?limit=${limit}`, { signal: ctrl.signal });
      if (!ctrl.signal.aborted) setState({ samples: rows, error: null, refreshing: false });
    } catch (err) {
      if (ctrl.signal.aborted) return;
      setState((s) => ({ ...s, error: err instanceof Error ? err.message : "Request failed.", refreshing: false }));
    }
  }, [limit]);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => {
      clearInterval(timer);
      controller.current?.abort();
    };
  }, [load]);

  return { ...state, refresh: load };
}
