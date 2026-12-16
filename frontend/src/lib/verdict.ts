/**
 * Verdict & severity vocabulary shared by every KacaBox screen.
 *
 * The backend emits:
 *   - sample verdicts:    "malicious" | "suspicious" | "clean"
 *   - indicator severity: "malicious" | "suspicious" | "informative"
 *   - live event severity:"malicious" | "suspicious" | "info"
 * Anything else (missing, legacy, typos) is treated as "unknown" / "info".
 */

export type Verdict = "malicious" | "suspicious" | "clean" | "unknown";
export type Severity = "malicious" | "suspicious" | "info";

/** Tailwind class bundles per tone. Colors come from the severity tokens in globals.css. */
export const TONE_CLASSES = {
  malicious: {
    text: "text-malicious",
    soft: "bg-malicious/12 text-malicious border-malicious/35",
    solid: "bg-malicious text-background",
    dot: "bg-malicious",
    /** Unfilled part of a meter: a lighter step of the same hue. */
    track: "bg-malicious/15",
    stroke: "var(--sev-malicious)",
  },
  suspicious: {
    text: "text-suspicious",
    soft: "bg-suspicious/12 text-suspicious border-suspicious/35",
    solid: "bg-suspicious text-background",
    dot: "bg-suspicious",
    track: "bg-suspicious/15",
    stroke: "var(--sev-suspicious)",
  },
  clean: {
    text: "text-clean",
    soft: "bg-clean/12 text-clean border-clean/35",
    solid: "bg-clean text-background",
    dot: "bg-clean",
    track: "bg-clean/15",
    stroke: "var(--sev-clean)",
  },
  info: {
    text: "text-info",
    soft: "bg-info/12 text-info border-info/35",
    solid: "bg-info text-background",
    dot: "bg-info",
    track: "bg-info/15",
    stroke: "var(--sev-info)",
  },
  unknown: {
    text: "text-unknown",
    soft: "bg-unknown/12 text-unknown border-unknown/35",
    solid: "bg-unknown text-background",
    dot: "bg-unknown",
    track: "bg-unknown/15",
    stroke: "var(--sev-unknown)",
  },
} as const;

export type Tone = keyof typeof TONE_CLASSES;

export function normalizeVerdict(value?: string | null): Verdict {
  switch ((value ?? "").trim().toLowerCase()) {
    case "malicious":
      return "malicious";
    case "suspicious":
      return "suspicious";
    case "clean":
    case "benign":
      return "clean";
    default:
      return "unknown";
  }
}

export function normalizeSeverity(value?: string | null): Severity {
  switch ((value ?? "").trim().toLowerCase()) {
    case "malicious":
    case "high":
    case "critical":
      return "malicious";
    case "suspicious":
    case "medium":
      return "suspicious";
    default:
      return "info";
  }
}

/**
 * Mirror of the backend scoring thresholds (backend/app/services/scoring.py):
 * >= 60 malicious, >= 20 suspicious, otherwise clean. Only use this when no
 * verdict was returned — the backend verdict also considers indicator severity.
 */
export function verdictFromScore(score: number): Verdict {
  if (score >= 60) return "malicious";
  if (score >= 20) return "suspicious";
  return "clean";
}

/** Sort key so lists can be ordered worst-first. */
export const SEVERITY_RANK: Record<Severity | Verdict, number> = {
  malicious: 3,
  suspicious: 2,
  info: 1,
  clean: 0,
  unknown: -1,
};
