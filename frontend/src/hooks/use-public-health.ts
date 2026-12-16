"use client";

import { useSyncExternalStore } from "react";

import { apiFetch, type PublicHealth } from "@/lib/api";

const POLL_MS = 60_000;

export interface PublicHealthState {
  health: PublicHealth | null;
  /** True once a request has failed and no newer request succeeded. */
  offline: boolean;
  loading: boolean;
}

const INITIAL: PublicHealthState = { health: null, offline: false, loading: true };

/*
 * One shared poller for the public GET /health endpoint (no auth). The top bar
 * and the Overview read the same snapshot, so the API is asked once per minute
 * however many components are mounted. Polling stops when nothing listens.
 */
let state: PublicHealthState = INITIAL;
let timer: ReturnType<typeof setTimeout> | undefined;
let inflight: Promise<void> | null = null;
const listeners = new Set<() => void>();

function emit(next: PublicHealthState) {
  state = next;
  listeners.forEach((l) => l());
}

function schedule() {
  if (timer) clearTimeout(timer);
  timer = listeners.size > 0 ? setTimeout(() => void poll(), POLL_MS) : undefined;
}

function poll(): Promise<void> {
  if (inflight) return inflight;
  inflight = apiFetch<PublicHealth>("/health")
    .then((health) => emit({ health, offline: false, loading: false }))
    .catch(() => emit({ ...state, offline: true, loading: false }))
    .finally(() => {
      inflight = null;
      schedule();
    });
  return inflight;
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  if (listeners.size === 1) void poll();
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timer) {
      clearTimeout(timer);
      timer = undefined;
    }
  };
}

/**
 * Fetch /health now (e.g. after a submission changed the sample counts). A
 * request already in flight may predate the change, so wait for it and ask again.
 */
export function refreshPublicHealth(): Promise<void> {
  return inflight ? inflight.then(() => poll()) : poll();
}

/** API reachability, egress mode, CAPEv2 and connector toggles, sample counters. */
export function usePublicHealth(): PublicHealthState {
  return useSyncExternalStore(
    subscribe,
    () => state,
    () => INITIAL
  );
}
