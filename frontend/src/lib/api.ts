export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080";

export interface SampleSummary {
  sha256: string;
  sha1: string;
  md5: string;
  imphash?: string | null;
  filename: string;
  file_size: number;
  file_type: string;
  mime_type: string;
  entropy: number;
  verdict: "clean" | "suspicious" | "malicious" | string;
  threat_score: number;
  malware_family?: string | null;
  tags: string[];
  first_seen: string;
  last_analyzed: string;
}

export interface Indicator {
  id: string;
  severity: "malicious" | "suspicious" | "informative" | string;
  category: string;
  title: string;
  description: string;
  mitre_tactic?: string | null;
  mitre_technique?: string | null;
  score_weight: number;
  source: string;
  evidence: Record<string, unknown>;
}

export interface AnalysisRun {
  id: string;
  stage: string;
  /** "interactive" (live cockpit) or "batch" (CAPEv2). */
  execution_mode?: string;
  os_profile: string;
  network_mode: string;
  duration_sec: number;
  vnc_port?: number | null;
  video_uri?: string | null;
  status: string;
  cape_task_id?: string | null;
  config_json: Record<string, unknown>;
  summary_json: Record<string, unknown>;
  error_message?: string | null;
  submitted_by?: string | null;
  started_at: string;
  expires_at?: string | null;
  finished_at?: string | null;
}

export interface GraphNode {
  id: string;
  label: string;
  node_type: string;
  metadata: Record<string, unknown>;
}

export interface GraphEdge {
  source: string;
  target: string;
  label: string;
}

export interface SocNote {
  id: string;
  author_email: string;
  tlp: string;
  ticket_ref?: string | null;
  content: string;
  created_at: string;
}

export interface ExtractedIocs {
  urls?: string[];
  ips?: string[];
  domains?: string[];
  registry_paths?: string[];
  interesting_strings?: string[];
}

export interface MitreAttackEntry {
  tactic: string;
  technique_id: string;
  /** Highest severity among the indicators mapped to this technique. */
  severity: string;
  indicators: string[];
}

/** One threat-intel hash lookup made at submission time (OpenCTI or MISP). */
export interface TiLookup {
  enabled?: boolean;
  matches?: Array<Record<string, unknown>>;
  error?: string;
}

export interface SampleOverview extends SampleSummary {
  static_metadata: Record<string, unknown>;
  extracted_iocs: ExtractedIocs;
  ti_enrichment: { opencti?: TiLookup; misp?: TiLookup } & Record<string, unknown>;
  indicator_counts: Record<string, number>;
  mitre_attack: MitreAttackEntry[];
  indicators: Indicator[];
  runs: AnalysisRun[];
  intel_graph: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  notes: SocNote[];
}

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("kacabox_token");
}

export function setStoredToken(token: string): void {
  if (typeof window !== "undefined") {
    localStorage.setItem("kacabox_token", token);
  }
}

export function clearStoredToken(): void {
  if (typeof window !== "undefined") {
    localStorage.removeItem("kacabox_token");
  }
}

/** Error thrown by {@link apiFetch}. `status` is the HTTP status, or 0 when the API was unreachable. */
export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const LOGIN_PATH = "/api/v1/auth/login";

/** Shown when the browser cannot reach the API at all (status 0). */
export const NETWORK_ERROR_MESSAGE = "Cannot reach the KacaBox API. Check that the backend is running.";

/**
 * Called when an authenticated request comes back 401 (expired or revoked token).
 * Clears the stored token and sends the user to the sign-in page, remembering
 * where they were. The sign-in request itself is excluded: a 401 there just
 * means wrong credentials.
 */
export function handleUnauthorized(path: string): void {
  if (typeof window === "undefined" || path === LOGIN_PATH) return;
  clearStoredToken();
  if (window.location.pathname.startsWith("/login")) return;
  const next = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  window.location.assign(`/login?reason=expired&next=${encodeURIComponent(next)}`);
}

function describeValidationError(detail: unknown): string | null {
  if (!Array.isArray(detail)) return null;
  const first = detail[0] as { loc?: unknown[]; msg?: string } | undefined;
  if (!first?.msg) return null;
  const field = Array.isArray(first.loc) ? first.loc[first.loc.length - 1] : undefined;
  return field ? `${String(field)}: ${first.msg}` : first.msg;
}

const STATUS_MESSAGES: Record<number, string> = {
  403: "Your role does not allow this action.",
  413: "The file is larger than the server accepts.",
};

/**
 * Readable message for a failed response: FastAPI's `detail` string, the first
 * 422 validation error, or the raw text. HTML error pages (e.g. from a reverse
 * proxy) are never shown to the user.
 */
export function errorMessageFromResponse(status: number, statusText: string, body: string): string {
  const fallback = STATUS_MESSAGES[status] ?? (statusText || `Request failed (HTTP ${status})`);
  const text = body.trim();
  if (!text) return fallback;
  try {
    const parsed = JSON.parse(text) as { detail?: unknown };
    if (typeof parsed.detail === "string" && parsed.detail.trim()) return parsed.detail;
    return describeValidationError(parsed.detail) ?? fallback;
  } catch {
    return text.startsWith("<") ? fallback : text;
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let resp: Response;
  try {
    resp = await fetch(`${API_BASE}${path}`, { ...init, headers });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(NETWORK_ERROR_MESSAGE, 0);
  }

  if (!resp.ok) {
    if (resp.status === 401) handleUnauthorized(path);
    const errText = await resp.text().catch(() => "");
    throw new ApiError(errorMessageFromResponse(resp.status, resp.statusText, errText), resp.status);
  }
  return resp.json() as Promise<T>;
}

export type PushTarget = "opencti" | "misp" | "elk";

/** Response of POST /api/v1/samples/{sha256}/push/{target}. */
export interface PushResult {
  pushed: boolean;
  /** Why nothing was sent (connector disabled). */
  reason?: string;
  object_count?: number;
  index?: string;
  bundle_preview?: unknown;
  event_preview?: unknown;
  ecs_preview?: unknown;
}

/** Response of POST /api/v1/submissions/file */
export interface SubmissionResponse {
  sha256: string;
  run_id: string;
  status: string;
  verdict: string;
  threat_score: number;
  /** True when the file was already known and the existing report was returned. */
  deduplicated: boolean;
  overview_url: string;
}

/** Response of GET /api/v1/auth/me */
export interface CurrentUser {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "analyst" | "readonly" | string;
  is_active: boolean;
  created_at: string;
}

/** Response of POST /api/v1/auth/login */
export interface LoginResponse {
  access_token: string;
  token_type: string;
  role: string;
  email: string;
}

/** Response of the public GET /health endpoint. */
export interface PublicHealth {
  status: string;
  app: string;
  network_mode: string;
  cape_enabled: boolean;
  integrations: { opencti: boolean; misp: boolean; elk: boolean };
  stats: { total_samples: number; malicious_samples: number; queued_detonations: number };
}

/** One connector probe in GET /api/v1/integrations/health (OpenCTI, MISP, ELK, CAPEv2). */
export interface ConnectorHealth {
  enabled: boolean;
  /** Missing when the connector is enabled but has no URL configured. */
  ok?: boolean;
  http_status?: number;
  error?: string;
}

export interface KvmHealth {
  enabled: boolean;
  dry_run: boolean;
  libvirt_uri: string;
  ready_for_live_kvm: boolean;
  dev_kvm_exists: boolean;
  dev_kvm_accessible: boolean;
  libvirt_socket_accessible: boolean;
  virsh: string | null;
  qemu_x86_64: string | null;
  ffmpeg: string | null;
}

export interface ClamavHealth {
  enabled: boolean;
  ok: boolean;
  status: string;
}

/** yara_manager.stats(), also returned by POST /api/v1/integrations/reload-yara. */
export interface YaraStats {
  engine: string;
  rules_dir: string;
  rule_file_count: number;
  rule_files: string[];
  compile_errors: string[];
  last_loaded_at: string | null;
}

/** GET /api/v1/integrations/health (live probes, up to 5 s per connector). */
export interface IntegrationsHealth {
  opencti?: ConnectorHealth;
  misp?: ConnectorHealth;
  elk?: ConnectorHealth;
  cape?: ConnectorHealth;
  kvm?: KvmHealth;
  clamav?: ClamavHealth;
  yara?: YaraStats;
}

/** GET /api/v1/auth/api-keys (the caller's own keys). */
export interface ApiKeyInfo {
  id: string;
  name: string;
  key_prefix: string;
  is_active: boolean;
  created_at: string;
  last_used_at: string | null;
}

/** POST /api/v1/auth/api-keys: the plaintext key is returned only here. */
export interface ApiKeyCreated {
  id: string;
  name: string;
  key_prefix: string;
  api_key: string;
}
