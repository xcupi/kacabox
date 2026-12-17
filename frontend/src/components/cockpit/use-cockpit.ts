"use client";

import * as React from "react";

import { API_BASE, ApiError, apiFetch, getStoredToken, type AnalysisRun } from "@/lib/api";
import { apiTime } from "@/lib/format";
import { recordRecentRun } from "@/lib/recent";

import type { CockpitSnapshot, LiveEvent, SessionPhase } from "./types";

/** State of the live telemetry WebSocket. */
export type LinkState = "connecting" | "live" | "reconnecting" | "offline";

const REFRESH_COALESCE_MS = 300;
const POLL_WHEN_OFFLINE_MS = 10_000;
const PING_MS = 25_000;
const RETRY_MIN_MS = 1_500;
const RETRY_MAX_MS = 10_000;

interface CockpitState {
  snap: CockpitSnapshot | null;
  error: ApiError | null;
  /** True while a reload with new filters is in flight (the old frame stays visible). */
  reloading: boolean;
  link: LinkState;
  refresh: () => void;
}

/**
 * Loads the cockpit snapshot and keeps it current: every event on the run's
 * telemetry WebSocket schedules a (coalesced) snapshot reload, the socket
 * reconnects with backoff, and while it is down a live run is polled instead.
 * `onEvent` sees each raw WebSocket event (control actions, new detections).
 */
export function useCockpit(runId: string, onlyImportant: boolean, onEvent?: (ev: LiveEvent) => void): CockpitState {
  const [snap, setSnap] = React.useState<CockpitSnapshot | null>(null);
  const [error, setError] = React.useState<ApiError | null>(null);
  const [reloading, setReloading] = React.useState(false);
  const [link, setLink] = React.useState<LinkState>("connecting");

  const importantRef = React.useRef(onlyImportant);
  const onEventRef = React.useRef(onEvent);
  React.useEffect(() => {
    onEventRef.current = onEvent;
  }, [onEvent]);

  const ctl = React.useRef({ inflight: false, again: false, timer: 0 as number, disposed: false });

  const load = React.useCallback(async () => {
    const c = ctl.current;
    if (c.inflight) {
      c.again = true;
      return;
    }
    c.inflight = true;
    try {
      do {
        c.again = false;
        const important = importantRef.current;
        const res = await apiFetch<CockpitSnapshot>(
          `/api/v1/runs/${encodeURIComponent(runId)}/cockpit?only_important=${important ? "true" : "false"}`,
        );
        if (c.disposed) return;
        if (important !== importantRef.current) {
          c.again = true; // filter changed while loading
          continue;
        }
        setSnap(res);
        setError(null);
      } while (c.again && !c.disposed);
    } catch (err) {
      if (!c.disposed) setError(err instanceof ApiError ? err : new ApiError(String(err), 0));
    } finally {
      c.inflight = false;
      if (!c.disposed) setReloading(false);
    }
  }, [runId]);

  const scheduleRefresh = React.useCallback(() => {
    const c = ctl.current;
    if (c.timer) return;
    c.timer = window.setTimeout(() => {
      c.timer = 0;
      void load();
    }, REFRESH_COALESCE_MS);
  }, [load]);

  // Initial load (and a fresh start when the run changes).
  React.useEffect(() => {
    ctl.current = { inflight: false, again: false, timer: 0, disposed: false };
    setSnap(null);
    setError(null);
    void load();
    return () => {
      ctl.current.disposed = true;
      if (ctl.current.timer) window.clearTimeout(ctl.current.timer);
    };
  }, [load]);

  // "Important only" toggles reload with the old frame kept on screen.
  React.useEffect(() => {
    if (importantRef.current === onlyImportant) return;
    importantRef.current = onlyImportant;
    setReloading(true);
    void load();
  }, [onlyImportant, load]);

  // Live telemetry socket.
  React.useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setLink("offline");
      return;
    }
    let ws: WebSocket | null = null;
    let retryTimer = 0;
    let delay = RETRY_MIN_MS;
    let closed = false;
    const base = API_BASE.replace(/^http/, "ws");

    const connect = () => {
      if (closed) return;
      ws = new WebSocket(
        `${base}/api/v1/runs/${encodeURIComponent(runId)}/ws/telemetry?token=${encodeURIComponent(token)}`,
      );
      ws.onopen = () => {
        delay = RETRY_MIN_MS;
        setLink("live");
        scheduleRefresh(); // catch up on anything sent while disconnected
      };
      ws.onmessage = (msg) => {
        let ev: LiveEvent | null = null;
        try {
          ev = JSON.parse(String(msg.data)) as LiveEvent;
        } catch {
          return;
        }
        if (ev && typeof ev === "object" && typeof ev.event_type === "string") onEventRef.current?.(ev);
        scheduleRefresh();
      };
      ws.onclose = (e) => {
        if (closed) return;
        if (e.code === 4401) {
          // Token rejected: a REST call will send the user to sign in if it expired.
          setLink("offline");
          void load();
          return;
        }
        setLink("reconnecting");
        retryTimer = window.setTimeout(connect, delay);
        delay = Math.min(RETRY_MAX_MS, delay * 2);
      };
    };

    setLink("connecting");
    connect();
    // The server ignores client text; a ping keeps proxies from closing an idle socket.
    const ping = window.setInterval(() => {
      if (ws?.readyState === WebSocket.OPEN) ws.send("ping");
    }, PING_MS);

    return () => {
      closed = true;
      window.clearTimeout(retryTimer);
      window.clearInterval(ping);
      ws?.close();
    };
  }, [runId, load, scheduleRefresh]);

  // Fallback polling for a running session while the socket is down.
  const running = snap ? isRunning(snap.run) : false;
  React.useEffect(() => {
    if (link === "live" || !running) return;
    const t = window.setInterval(() => void load(), POLL_WHEN_OFFLINE_MS);
    return () => window.clearInterval(t);
  }, [link, running, load]);

  // Keep the sidebar's "Recent sessions" current (only when something changes).
  const recentKey = snap ? `${snap.run.id}|${snap.run.status}|${snap.sample_filename}` : "";
  React.useEffect(() => {
    if (!snap) return;
    recordRecentRun({
      runId: snap.run.id,
      sha256: snap.sample_sha256,
      filename: snap.sample_filename,
      status: snap.run.status,
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [recentKey]);

  const refresh = React.useCallback(() => void load(), [load]);
  return { snap, error, reloading, link, refresh };
}

export function isRunning(run: AnalysisRun): boolean {
  return run.status !== "completed" && run.status !== "failed";
}

/** Clock that ticks every second while `active` (for the session countdown). */
export function useNow(active: boolean): number {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    setNow(Date.now());
    if (!active) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [active]);
  return now;
}

/**
 * Clock for the page as a whole: it only moves when the run's deadline passes,
 * so the cockpit flips to "overtime" without re-rendering every second.
 */
export function useDeadlineNow(run: AnalysisRun | undefined): number {
  const [now, setNow] = React.useState(() => Date.now());
  const expires = run ? apiTime(run.expires_at) : Number.NaN;
  const running = run ? isRunning(run) : false;
  React.useEffect(() => {
    setNow(Date.now());
    if (!running || !Number.isFinite(expires)) return;
    const wait = expires - Date.now();
    if (wait <= 0) return;
    const t = window.setTimeout(() => setNow(Date.now()), Math.min(wait + 50, 2_147_000_000));
    return () => window.clearTimeout(t);
  }, [expires, running]);
  return now;
}

export function sessionPhase(run: AnalysisRun, now: number): SessionPhase {
  if (run.status === "failed") return "failed";
  if (run.status === "completed") return "finished";
  if (run.execution_mode !== "interactive") return "batch";
  if (run.status === "queued") return "starting";
  const expires = apiTime(run.expires_at);
  if (Number.isFinite(expires) && now >= expires) return "overtime";
  return "live";
}

/** Seconds left on an interactive session (0 when over), or null without a deadline. */
export function secondsLeft(run: AnalysisRun, now: number): number | null {
  const expires = apiTime(run.expires_at);
  if (!Number.isFinite(expires)) return null;
  return Math.max(0, Math.ceil((expires - now) / 1000));
}
