import type { SampleSummary } from "@/lib/api";
import { apiTime } from "@/lib/format";
import { normalizeVerdict, type Verdict } from "@/lib/verdict";

/**
 * Aggregations for the Overview charts. They run on the latest samples the
 * search endpoint returns (at most 200), so every chart states its window.
 */

export const VERDICT_ORDER: readonly Verdict[] = ["malicious", "suspicious", "clean", "unknown"];

export interface VerdictSlice {
  verdict: Verdict;
  count: number;
  /** 0–1 */
  share: number;
}

export function verdictMix(samples: readonly SampleSummary[]): VerdictSlice[] {
  const counts: Record<Verdict, number> = { malicious: 0, suspicious: 0, clean: 0, unknown: 0 };
  for (const s of samples) counts[normalizeVerdict(s.verdict)] += 1;
  const total = samples.length;
  return VERDICT_ORDER.map((verdict) => ({
    verdict,
    count: counts[verdict],
    share: total > 0 ? counts[verdict] / total : 0,
  }));
}

export interface ScoreBin {
  lo: number;
  hi: number;
  count: number;
}

/** Ten bins of ten points; the last bin includes 100. */
export function scoreHistogram(samples: readonly SampleSummary[]): ScoreBin[] {
  const bins: ScoreBin[] = Array.from({ length: 10 }, (_, i) => ({ lo: i * 10, hi: i === 9 ? 100 : i * 10 + 9, count: 0 }));
  for (const s of samples) {
    const score = Number.isFinite(s.threat_score) ? Math.min(100, Math.max(0, s.threat_score)) : 0;
    bins[Math.min(9, Math.floor(score / 10))].count += 1;
  }
  return bins;
}

export interface FamilyCount {
  name: string;
  count: number;
}

/** Most frequent malware families (case-insensitive), largest first. */
export function topFamilies(samples: readonly SampleSummary[], limit = 5): FamilyCount[] {
  const byKey = new Map<string, FamilyCount>();
  for (const s of samples) {
    const name = s.malware_family?.trim();
    if (!name) continue;
    const key = name.toLowerCase();
    const entry = byKey.get(key);
    if (entry) entry.count += 1;
    else byKey.set(key, { name, count: 1 });
  }
  return [...byKey.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)).slice(0, limit);
}

/** Samples whose last analysis happened after `sinceMs` (epoch ms). */
export function countAnalyzedSince(samples: readonly SampleSummary[], sinceMs: number): number {
  let n = 0;
  for (const s of samples) {
    const t = apiTime(s.last_analyzed);
    if (Number.isFinite(t) && t >= sinceMs) n += 1;
  }
  return n;
}

/**
 * Clean integer axis ticks for counts: 3–5 ticks from 0, steps of 1, 2, 2.5 or 5 × 10ⁿ,
 * ending at the smallest round top that leaves ~12% headroom above `max`
 * (room for a value label on the tallest bar).
 */
export function niceTicks(max: number, headroom = 1.12): number[] {
  if (!(max > 0)) return [0, 1];
  const target = max * headroom;
  const exp = Math.floor(Math.log10(target));
  let best: { top: number; step: number } | null = null;
  for (let e = Math.max(0, exp - 1); e <= exp + 1; e++) {
    for (const m of [1, 2, 2.5, 5]) {
      const step = m * 10 ** e;
      if (!Number.isInteger(step)) continue;
      const top = Math.ceil(target / step) * step;
      const count = top / step + 1;
      if (count < 3 || count > 5) continue;
      if (!best || top < best.top || (top === best.top && step > best.step)) best = { top, step };
    }
  }
  const { top, step } = best ?? { top: Math.ceil(target), step: Math.ceil(target) };
  const ticks: number[] = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  return ticks;
}

const ATTACK_TECHNIQUE = /^T\d{4}(?:\.\d{3})?$/i;

/** Tags such as "T1059.001" are MITRE ATT&CK technique IDs added by QuickScan. */
export function isAttackTechnique(tag: string): boolean {
  return ATTACK_TECHNIQUE.test(tag.trim());
}
