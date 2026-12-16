"use client";

import { useSyncExternalStore } from "react";

/**
 * Recently opened samples and live sessions, kept per browser in localStorage
 * so the sidebar and command palette can offer quick jumps. Purely a viewer
 * convenience: it is cleared on sign-out and never sent to the API.
 */

const STORAGE_KEY = "kacabox_recent_v1";
const CHANGE_EVENT = "kacabox:recent-change";
const MAX_SAMPLES = 8;
const MAX_RUNS = 5;

export interface RecentSample {
  sha256: string;
  filename: string;
  verdict: string;
  score: number;
  at: number;
}

export interface RecentRun {
  runId: string;
  sha256: string;
  filename: string;
  status: string;
  at: number;
}

export interface RecentState {
  samples: RecentSample[];
  runs: RecentRun[];
}

const EMPTY: RecentState = { samples: [], runs: [] };

let cachedRaw: string | null = null;
let cachedState: RecentState = EMPTY;

function readRaw(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function parse(raw: string | null): RecentState {
  if (!raw) return EMPTY;
  try {
    const parsed = JSON.parse(raw) as Partial<RecentState>;
    return {
      samples: Array.isArray(parsed.samples) ? parsed.samples.slice(0, MAX_SAMPLES) : [],
      runs: Array.isArray(parsed.runs) ? parsed.runs.slice(0, MAX_RUNS) : [],
    };
  } catch {
    return EMPTY;
  }
}

function getSnapshot(): RecentState {
  const raw = readRaw();
  if (raw !== cachedRaw) {
    cachedRaw = raw;
    cachedState = parse(raw);
  }
  return cachedState;
}

function getServerSnapshot(): RecentState {
  return EMPTY;
}

function subscribe(onChange: () => void): () => void {
  const onStorage = (e: StorageEvent) => {
    if (e.key === STORAGE_KEY || e.key === null) onChange();
  };
  window.addEventListener("storage", onStorage);
  window.addEventListener(CHANGE_EVENT, onChange);
  return () => {
    window.removeEventListener("storage", onStorage);
    window.removeEventListener(CHANGE_EVENT, onChange);
  };
}

function write(next: RecentState): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Storage full or blocked (private mode): recents are optional.
  }
  window.dispatchEvent(new Event(CHANGE_EVENT));
}

export function useRecent(): RecentState {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

export function recordRecentSample(sample: Omit<RecentSample, "at">): void {
  if (typeof window === "undefined" || !sample.sha256) return;
  const state = getSnapshot();
  const samples = [
    { ...sample, at: Date.now() },
    ...state.samples.filter((s) => s.sha256 !== sample.sha256),
  ].slice(0, MAX_SAMPLES);
  write({ ...state, samples });
}

export function recordRecentRun(run: Omit<RecentRun, "at">): void {
  if (typeof window === "undefined" || !run.runId) return;
  const state = getSnapshot();
  const runs = [{ ...run, at: Date.now() }, ...state.runs.filter((r) => r.runId !== run.runId)].slice(0, MAX_RUNS);
  write({ ...state, runs });
}

export function clearRecent(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
  window.dispatchEvent(new Event(CHANGE_EVENT));
}
