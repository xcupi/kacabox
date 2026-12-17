import type { ExtractedIocs, GraphNode, Indicator, SampleOverview } from "@/lib/api";
import { describeTechnique } from "@/lib/attack";
import { defang } from "@/lib/ioc";
import { normalizeSeverity, normalizeVerdict, SEVERITY_RANK, type Severity, type Verdict } from "@/lib/verdict";

/**
 * Report helpers. The verdict logic mirrors backend/app/services/scoring.py
 * (compute_verdict_and_score) so the UI can explain a verdict without any
 * new API: score = sum of indicator weights capped at 100; malicious at 60,
 * or at 45 when a malicious indicator fired; suspicious at 20, or whenever a
 * malicious indicator fired. Archives inherit a worse verdict from an
 * extracted file (submissions.py).
 */

export const SCORE_THRESHOLDS = { suspicious: 20, maliciousWithIndicator: 45, malicious: 60 } as const;

export interface SeverityContribution {
  severity: Severity;
  count: number;
  weight: number;
}

export type VerdictRule =
  "score-malicious" | "indicator-malicious" | "score-suspicious" | "indicator-suspicious" | "clean";

export interface VerdictExplanation {
  verdict: Verdict;
  score: number;
  /** Sum of all indicator weights before the cap. */
  rawScore: number;
  /** min(100, rawScore): what the indicators alone are worth. */
  indicatorScore: number;
  contributions: SeverityContribution[];
  hasMaliciousIndicator: boolean;
  computedVerdict: Verdict;
  rule: VerdictRule;
  /** An extracted file whose verdict was passed up to this archive. */
  raisedBy: { filename: string; sha256: string | null; verdict: Verdict } | null;
  /** The stored verdict and score match what the indicators produce. */
  matchesIndicators: boolean;
  /** Highest-weight indicators, biggest first. */
  top: Indicator[];
  /** One sentence for the report header. */
  sentence: string;
}

const VERDICT_RANK: Record<Verdict, number> = { unknown: 0, clean: 1, suspicious: 2, malicious: 3 };

function weightOf(ind: Indicator): number {
  return Math.max(0, Number(ind.score_weight) || 0);
}

export function explainVerdict(data: SampleOverview): VerdictExplanation {
  const verdict = normalizeVerdict(data.verdict);
  const score = Math.round(data.threat_score);

  const order: Severity[] = ["malicious", "suspicious", "info"];
  const contributions = order.map((severity) => {
    const items = data.indicators.filter((i) => normalizeSeverity(i.severity) === severity);
    return { severity, count: items.length, weight: items.reduce((sum, i) => sum + weightOf(i), 0) };
  });
  const rawScore = contributions.reduce((sum, c) => sum + c.weight, 0);
  const indicatorScore = Math.min(100, rawScore);
  const hasMaliciousIndicator = contributions[0].count > 0;

  let rule: VerdictRule;
  let computedVerdict: Verdict;
  if (indicatorScore >= SCORE_THRESHOLDS.malicious) {
    rule = "score-malicious";
    computedVerdict = "malicious";
  } else if (hasMaliciousIndicator && indicatorScore >= SCORE_THRESHOLDS.maliciousWithIndicator) {
    rule = "indicator-malicious";
    computedVerdict = "malicious";
  } else if (indicatorScore >= SCORE_THRESHOLDS.suspicious) {
    rule = "score-suspicious";
    computedVerdict = "suspicious";
  } else if (hasMaliciousIndicator) {
    rule = "indicator-suspicious";
    computedVerdict = "suspicious";
  } else {
    rule = "clean";
    computedVerdict = "clean";
  }

  const matchesIndicators = computedVerdict === verdict && indicatorScore === score;

  let raisedBy: VerdictExplanation["raisedBy"] = null;
  if (!matchesIndicators && (VERDICT_RANK[verdict] > VERDICT_RANK[computedVerdict] || score > indicatorScore)) {
    const files = data.intel_graph.nodes
      .filter((n) => n.node_type === "file" && typeof n.metadata.verdict === "string")
      .map((n) => ({
        filename: typeof n.metadata.filename === "string" ? n.metadata.filename : n.label,
        sha256: typeof n.metadata.sha256 === "string" ? n.metadata.sha256 : null,
        verdict: normalizeVerdict(String(n.metadata.verdict)),
      }))
      .sort((a, b) => VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict]);
    if (files.length > 0 && VERDICT_RANK[files[0].verdict] >= VERDICT_RANK[verdict]) raisedBy = files[0];
  }

  const top = [...data.indicators]
    .sort((a, b) => weightOf(b) - weightOf(a))
    .filter((i) => weightOf(i) > 0)
    .slice(0, 3);

  return {
    verdict,
    score,
    rawScore,
    indicatorScore,
    contributions,
    hasMaliciousIndicator,
    computedVerdict,
    rule,
    raisedBy,
    matchesIndicators,
    top,
    sentence: verdictSentence({ rule, indicatorScore, raisedBy, matchesIndicators, count: data.indicators.length }),
  };
}

function verdictSentence({
  rule,
  indicatorScore,
  raisedBy,
  matchesIndicators,
  count,
}: {
  rule: VerdictRule;
  indicatorScore: number;
  raisedBy: VerdictExplanation["raisedBy"];
  matchesIndicators: boolean;
  count: number;
}): string {
  if (raisedBy) {
    return `Raised by the extracted file ${raisedBy.filename} (${capitalize(raisedBy.verdict)}). An archive takes the verdict of its most severe file; its own indicators score ${indicatorScore}.`;
  }
  if (!matchesIndicators) {
    return `The stored verdict differs from the current indicators (score ${indicatorScore}); it may come from an earlier analysis.`;
  }
  switch (rule) {
    case "score-malicious":
      return `The indicators add up to ${indicatorScore}, at or above the malicious threshold of ${SCORE_THRESHOLDS.malicious}.`;
    case "indicator-malicious":
      return `A malicious indicator fired and the score is ${indicatorScore}; with a malicious indicator the threshold drops to ${SCORE_THRESHOLDS.maliciousWithIndicator}.`;
    case "score-suspicious":
      return `The indicators add up to ${indicatorScore}: above the suspicious threshold of ${SCORE_THRESHOLDS.suspicious}, below the malicious threshold.`;
    case "indicator-suspicious":
      return `A malicious indicator fired, but the indicators only add up to ${indicatorScore}.`;
    case "clean":
      return count === 0
        ? "No indicator fired during static analysis."
        : `The indicators add up to ${indicatorScore}, below the suspicious threshold of ${SCORE_THRESHOLDS.suspicious}, and none is malicious.`;
  }
}

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

export interface IndicatorGroup {
  severity: Severity;
  items: Indicator[];
}

/** Malicious, suspicious, then informative; heaviest first within each group. */
export function groupIndicators(indicators: readonly Indicator[]): IndicatorGroup[] {
  const order: Severity[] = ["malicious", "suspicious", "info"];
  return order
    .map((severity) => ({
      severity,
      items: indicators
        .filter((i) => normalizeSeverity(i.severity) === severity)
        .sort((a, b) => weightOf(b) - weightOf(a) || a.title.localeCompare(b.title)),
    }))
    .filter((g) => g.items.length > 0);
}

export type IocKind = "domain" | "ip" | "url" | "registry";

export interface IocRow {
  kind: IocKind;
  value: string;
}

export function flattenIocs(iocs: ExtractedIocs): IocRow[] {
  return [
    ...(iocs.domains ?? []).map((value) => ({ kind: "domain" as const, value })),
    ...(iocs.ips ?? []).map((value) => ({ kind: "ip" as const, value })),
    ...(iocs.urls ?? []).map((value) => ({ kind: "url" as const, value })),
    ...(iocs.registry_paths ?? []).map((value) => ({ kind: "registry" as const, value })),
  ];
}

/** Network IOCs are defanged on request; registry paths are never changed. */
export function displayIoc(row: IocRow, defanged: boolean): string {
  return defanged && row.kind !== "registry" ? defang(row.value) : row.value;
}

/** Sample, file and related-sample nodes open a report; other nodes search the Samples page. */
export function nodeHref(node: GraphNode): string | null {
  const sha = typeof node.metadata.sha256 === "string" ? node.metadata.sha256 : null;
  if (node.node_type === "root_sample") return null;
  if (sha && (node.node_type === "related_sample" || node.node_type === "file")) return `/sample/${sha}`;
  if (["domain", "ip", "url", "family", "yara_rule"].includes(node.node_type)) {
    return `/samples?q=${encodeURIComponent(node.label)}`;
  }
  return null;
}

/** Markdown triage summary ("Copy summary for LLM"). Network IOCs are defanged. */
export function buildMarkdownSummary(data: SampleOverview, explanation: VerdictExplanation): string {
  const list = (values: string[] | undefined, transform: (v: string) => string = (v) => v) =>
    values && values.length > 0 ? values.slice(0, 25).map(transform).join(", ") : "None";
  const attack = data.mitre_attack
    .map((m) => {
      const info = describeTechnique(m.technique_id);
      return `${info.id}${info.name ? ` ${info.name}` : ""} (${m.tactic})`;
    })
    .join(", ");
  return [
    "# KacaBox Malware Triage Summary",
    `- **Filename**: ${data.filename}`,
    `- **SHA-256**: \`${data.sha256}\``,
    `- **SHA-1 / MD5**: \`${data.sha1}\` / \`${data.md5}\``,
    `- **Verdict**: ${explanation.verdict.toUpperCase()} (${explanation.score}/100)`,
    `- **Why**: ${explanation.sentence}`,
    `- **Family**: ${data.malware_family || "Unknown"}`,
    `- **File type / entropy**: ${data.file_type} (entropy ${data.entropy})`,
    `- **MITRE ATT&CK**: ${attack || "None"}`,
    `- **Indicators**: ${data.indicators.map((i) => `[${i.severity}] ${i.title} (+${weightOf(i)})`).join("; ") || "None"}`,
    `- **Domains (defanged)**: ${list(data.extracted_iocs.domains, defang)}`,
    `- **IPs (defanged)**: ${list(data.extracted_iocs.ips, defang)}`,
    `- **URLs (defanged)**: ${list(data.extracted_iocs.urls, defang)}`,
  ].join("\n");
}

export const OS_PROFILES: Record<string, string> = {
  win10_x64: "Windows 10 x64",
  win11_x64: "Windows 11 x64",
  ubuntu24_x64: "Ubuntu 24.04 x64",
  static: "Static analysis",
};

export const RUN_NETWORKS: Record<string, string> = {
  inetsim: "INetSim (simulated)",
  tor: "Tor",
  wireguard_vpn: "WireGuard (kill-switch)",
  none: "No network",
};

export function compareSeverity(a: string, b: string): number {
  return SEVERITY_RANK[normalizeSeverity(b)] - SEVERITY_RANK[normalizeSeverity(a)];
}
