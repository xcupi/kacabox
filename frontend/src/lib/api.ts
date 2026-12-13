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
  os_profile: string;
  network_mode: string;
  duration_sec: number;
  status: string;
  config_json: Record<string, unknown>;
  summary_json: Record<string, unknown>;
  submitted_by?: string | null;
  started_at: string;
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

export interface SampleOverview extends SampleSummary {
  static_metadata: Record<string, unknown>;
  extracted_iocs: {
    urls?: string[];
    ips?: string[];
    domains?: string[];
    registry_paths?: string[];
    interesting_strings?: string[];
  };
  ti_enrichment: Record<string, unknown>;
  indicator_counts: Record<string, number>;
  mitre_attack: Array<{
    tactic: string;
    technique_id: string;
    severity: string;
    indicators: string[];
  }>;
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

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!resp.ok) {
    const errText = await resp.text();
    let message = errText || resp.statusText;
    try {
      const parsed = JSON.parse(errText) as { detail?: string };
      if (typeof parsed.detail === "string" && parsed.detail.trim()) {
        message = parsed.detail;
      }
    } catch {
      // keep raw text fallback
    }
    throw new Error(message);
  }
  return resp.json() as Promise<T>;
}

export function verdictBadgeClass(verdict: string): string {
  switch (verdict.toLowerCase()) {
    case "malicious":
      return "bg-rose-500/20 text-rose-300 border-rose-500/40";
    case "suspicious":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
    default:
      return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
  }
}
