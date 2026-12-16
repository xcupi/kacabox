"use client";

import { useSyncExternalStore } from "react";

import { ApiError, type SubmissionResponse } from "@/lib/api";
import { uploadSample, UploadCancelledError, type UploadHandle } from "@/lib/upload";

/**
 * Client-side submission queue.
 *
 * Files are uploaded one at a time (QuickScan runs inside the request, so
 * parallel uploads would only compete for the same analyzers). The queue lives
 * at module level, so an upload keeps going while the analyst moves to another
 * page; a notifier in the app shell reports results that finish off-screen.
 */

/** Fired by the "Submit sample" shortcuts so the dropzone takes focus even when the URL hash is already #submit. */
export const FOCUS_SUBMIT_EVENT = "kacabox:focus-submit";

export function requestSubmitFocus(): void {
  window.dispatchEvent(new Event(FOCUS_SUBMIT_EVENT));
}

export type SubmitStatus = "queued" | "uploading" | "analyzing" | "done" | "error" | "cancelled";

export interface SubmitItem {
  id: string;
  file: File;
  name: string;
  size: number;
  /** Ask the server to run QuickScan again when the file is already known. */
  reanalyze: boolean;
  status: SubmitStatus;
  /** Upload progress 0–1 (only meaningful while uploading). */
  progress: number;
  result?: SubmissionResponse;
  error?: string;
  /** Files added together share a batch (one summary toast per multi-file batch). */
  batchId: number;
  batchSize: number;
  /** Open the report when done: only for a file submitted on its own from the dropzone. */
  autoOpen: boolean;
}

export type SubmitEvent =
  | { type: "done"; item: SubmitItem; openReport: boolean; panelVisible: boolean }
  | { type: "error"; item: SubmitItem; panelVisible: boolean }
  | { type: "batch-finished"; items: SubmitItem[]; panelVisible: boolean };

interface QueueState {
  items: SubmitItem[];
}

const EMPTY_STATE: QueueState = { items: [] };

let state: QueueState = EMPTY_STATE;
let nextId = 1;
let nextBatch = 1;
let active: { id: string; handle: UploadHandle } | null = null;
let visiblePanels = 0;

const listeners = new Set<() => void>();
const eventListeners = new Set<(event: SubmitEvent) => void>();

function setItems(items: SubmitItem[]) {
  state = { items };
  listeners.forEach((l) => l());
}

function patch(id: string, changes: Partial<SubmitItem>) {
  setItems(state.items.map((item) => (item.id === id ? { ...item, ...changes } : item)));
}

function emit(event: SubmitEvent) {
  eventListeners.forEach((l) => l(event));
}

function find(id: string): SubmitItem | undefined {
  return state.items.find((item) => item.id === id);
}

export function isPending(item: SubmitItem): boolean {
  return item.status === "queued" || item.status === "uploading" || item.status === "analyzing";
}

function pump() {
  if (active) return;
  const next = state.items.find((item) => item.status === "queued");
  if (next) start(next);
}

function start(item: SubmitItem) {
  patch(item.id, { status: "uploading", progress: 0, error: undefined, result: undefined });
  let lastPercent = -1;
  const handle = uploadSample(item.file, item.reanalyze, {
    onProgress: (loaded, total) => {
      const percent = total > 0 ? Math.floor((loaded / total) * 100) : 0;
      if (percent !== lastPercent && find(item.id)?.status === "uploading") {
        lastPercent = percent;
        patch(item.id, { progress: percent / 100 });
      }
    },
    onUploaded: () => {
      if (find(item.id)?.status === "uploading") patch(item.id, { status: "analyzing", progress: 1 });
    },
  });
  active = { id: item.id, handle };

  handle.promise
    .then((result) => {
      patch(item.id, { status: "done", progress: 1, result });
      const done = find(item.id);
      if (!done) return;
      const othersPending = state.items.some((i) => i.id !== item.id && isPending(i));
      emit({
        type: "done",
        item: done,
        openReport: done.autoOpen && !othersPending && visiblePanels > 0,
        panelVisible: visiblePanels > 0,
      });
    })
    .catch((err: unknown) => {
      if (err instanceof UploadCancelledError) {
        patch(item.id, { status: "cancelled", progress: 0 });
        return;
      }
      const message = err instanceof ApiError || err instanceof Error ? err.message : "Upload failed.";
      patch(item.id, { status: "error", error: message });
      const failed = find(item.id);
      if (failed) emit({ type: "error", item: failed, panelVisible: visiblePanels > 0 });
    })
    .finally(() => {
      active = null;
      const batch = state.items.filter((i) => i.batchId === item.batchId);
      if (batch.length > 1 && batch.every((i) => !isPending(i))) {
        emit({ type: "batch-finished", items: batch, panelVisible: visiblePanels > 0 });
      }
      pump();
    });
}

/** Adds files to the end of the queue and starts uploading if idle. */
export function enqueueFiles(files: File[], reanalyze: boolean): void {
  if (files.length === 0) return;
  const batchId = nextBatch++;
  const added: SubmitItem[] = files.map((file) => ({
    id: `upload-${nextId++}`,
    file,
    name: file.name || "unnamed file",
    size: file.size,
    reanalyze,
    status: file.size === 0 ? "error" : "queued",
    progress: 0,
    error: file.size === 0 ? "This file is empty." : undefined,
    batchId,
    batchSize: files.length,
    autoOpen: files.length === 1,
  }));
  setItems([...state.items, ...added]);
  pump();
}

/** Removes a queued file, or aborts the upload in progress. Files already being analyzed cannot be stopped. */
export function cancelItem(id: string): void {
  const item = find(id);
  if (!item) return;
  if (item.status === "queued") {
    setItems(state.items.filter((i) => i.id !== id));
  } else if (item.status === "uploading" && active?.id === id) {
    active.handle.abort();
  }
}

/** Puts a failed or cancelled file back in the queue. */
export function retryItem(id: string): void {
  const item = find(id);
  if (!item || isPending(item) || item.status === "done") return;
  patch(id, { status: "queued", progress: 0, error: undefined });
  pump();
}

/**
 * Submits a file that came back deduplicated again, asking the server to re-run
 * QuickScan. The row updates in place; the analyst stays on the list.
 */
export function reanalyzeItem(id: string): void {
  const item = find(id);
  if (!item || isPending(item)) return;
  patch(id, {
    status: "queued",
    reanalyze: true,
    progress: 0,
    error: undefined,
    result: undefined,
    batchSize: 1,
    batchId: nextBatch++,
    autoOpen: false,
  });
  pump();
}

export function removeItem(id: string): void {
  const item = find(id);
  if (!item || isPending(item)) return;
  setItems(state.items.filter((i) => i.id !== id));
}

export function clearFinished(): void {
  setItems(state.items.filter(isPending));
}

/** Drops everything (used on sign-out so the next user never sees these files). */
export function resetSubmitQueue(): void {
  const running = active;
  setItems([]);
  running?.handle.abort();
}

/** The submit panel registers while mounted, so results can open the report in place. */
export function registerSubmitPanel(): () => void {
  visiblePanels += 1;
  return () => {
    visiblePanels = Math.max(0, visiblePanels - 1);
  };
}

export function subscribeSubmitEvents(listener: (event: SubmitEvent) => void): () => void {
  eventListeners.add(listener);
  return () => {
    eventListeners.delete(listener);
  };
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useSubmitQueue(): SubmitItem[] {
  return useSyncExternalStore(
    subscribe,
    () => state.items,
    () => EMPTY_STATE.items
  );
}
