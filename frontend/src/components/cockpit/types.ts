import type { AnalysisRun } from "@/lib/api";

/** LiveEventOut — one telemetry event (also the WebSocket message format). */
export interface LiveEvent {
  id: string;
  run_id?: string;
  event_type: string;
  timeshift_ms: number;
  pid?: number | null;
  ppid?: number | null;
  process_name?: string | null;
  severity: string;
  is_important: boolean;
  payload: Record<string, unknown>;
  created_at?: string;
}

/** CockpitProcessNode. */
export interface ProcessNode {
  pid: number;
  ppid?: number | null;
  name: string;
  cmdline: string;
  username: string;
  integrity_level: string;
  start_ms: number;
  exit_ms?: number | null;
  severity: string;
  threat_score: number;
  badges: string[];
  counts: { files: number; registry: number; network: number };
  is_important: boolean;
}

export interface MetricPoint {
  timeshift_ms: number;
  cpu_percent: number;
  ram_percent: number;
}

/** GET /api/v1/runs/{run_id}/cockpit (CockpitSnapshotOut). */
export interface CockpitSnapshot {
  run: AnalysisRun;
  sample_sha256: string;
  sample_filename: string;
  verdict: string;
  threat_score: number;
  malware_family?: string | null;
  tags: string[];
  vnc_ws_path?: string | null;
  telemetry_ws_path: string;
  only_important: boolean;
  metrics: MetricPoint[];
  processes: ProcessNode[];
  http_requests: LiveEvent[];
  connections: LiveEvent[];
  dns_requests: LiveEvent[];
  network_threats: LiveEvent[];
  files_modified: LiveEvent[];
  registry_events: LiveEvent[];
  debug_output: LiveEvent[];
  alerts: LiveEvent[];
}

/** Telemetry tabs; "detections" lists `alerts` (network threats + behavior alerts). */
export type TelemetryKind = "detections" | "http" | "connections" | "dns" | "files" | "registry" | "debug";

export const TELEMETRY_SOURCE: Record<TelemetryKind, keyof CockpitSnapshot> = {
  detections: "alerts",
  http: "http_requests",
  connections: "connections",
  dns: "dns_requests",
  files: "files_modified",
  registry: "registry_events",
  debug: "debug_output",
};

export function telemetryRows(snap: CockpitSnapshot, kind: TelemetryKind): LiveEvent[] {
  return (snap[TELEMETRY_SOURCE[kind]] as LiveEvent[] | undefined) ?? [];
}

/**
 * Where the session is, derived from the run: an interactive run is "live"
 * until its timer runs out ("overtime" while it still runs), then "finished".
 */
export type SessionPhase = "starting" | "live" | "overtime" | "batch" | "finished" | "failed";
