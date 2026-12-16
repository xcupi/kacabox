"use client";

import { useEffect, useState } from "react";

import { apiFetch, type PublicHealth } from "@/lib/api";

const POLL_MS = 60_000;

interface PublicHealthState {
  health: PublicHealth | null;
  /** True once a request has failed and no newer request succeeded. */
  offline: boolean;
  loading: boolean;
}

/**
 * Polls the public GET /health endpoint (no auth) for the shell's status area:
 * API reachability, egress mode, CAPEv2 and connector toggles.
 */
export function usePublicHealth(): PublicHealthState {
  const [state, setState] = useState<PublicHealthState>({ health: null, offline: false, loading: true });

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    async function poll() {
      try {
        const health = await apiFetch<PublicHealth>("/health");
        if (!cancelled) setState({ health, offline: false, loading: false });
      } catch {
        if (!cancelled) setState((s) => ({ ...s, offline: true, loading: false }));
      } finally {
        if (!cancelled) timer = setTimeout(poll, POLL_MS);
      }
    }

    poll();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, []);

  return state;
}
