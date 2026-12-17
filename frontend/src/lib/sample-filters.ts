/**
 * Filters for the Samples page, kept in the URL (?q=&verdict=&min_score=) so a
 * filtered view can be bookmarked or shared with another analyst.
 */

export type VerdictFilter = "malicious" | "suspicious" | "clean";

export interface SampleFilters {
  q: string;
  verdict: VerdictFilter | null;
  minScore: number | null;
}

export const VERDICT_FILTERS: readonly VerdictFilter[] = ["malicious", "suspicious", "clean"];

/** 20 and 60 are the backend scoring thresholds (suspicious / malicious). */
export const SCORE_PRESETS: readonly number[] = [20, 40, 60, 80];

/** Rows per page when browsing (GET /api/v1/samples). */
export const PAGE_SIZE = 50;

/** The search endpoint returns at most this many rows and has no offset. */
export const SEARCH_CAP = 200;

const MAX_QUERY_LENGTH = 256;

interface ParamsLike {
  get(name: string): string | null;
}

export function parseSampleFilters(params: ParamsLike): SampleFilters {
  const q = (params.get("q") ?? "").trim().slice(0, MAX_QUERY_LENGTH);
  const rawVerdict = (params.get("verdict") ?? "").toLowerCase();
  const verdict = (VERDICT_FILTERS as readonly string[]).includes(rawVerdict) ? (rawVerdict as VerdictFilter) : null;
  const rawScore = params.get("min_score");
  const score = rawScore !== null && /^\d{1,3}$/.test(rawScore) ? Number(rawScore) : NaN;
  const minScore = Number.isInteger(score) && score > 0 && score <= 100 ? score : null;
  return { q, verdict, minScore };
}

export function sampleFiltersToSearch(filters: SampleFilters): string {
  const params = new URLSearchParams();
  if (filters.q) params.set("q", filters.q);
  if (filters.verdict) params.set("verdict", filters.verdict);
  if (filters.minScore !== null) params.set("min_score", String(filters.minScore));
  const query = params.toString();
  return query ? `?${query}` : "";
}

export function hasActiveFilters(filters: SampleFilters): boolean {
  return Boolean(filters.q) || filters.verdict !== null || filters.minScore !== null;
}

/**
 * Plain browsing pages through GET /api/v1/samples (offset + "Load more").
 * A text query or score filter needs GET /api/v1/search, which returns one
 * capped page.
 */
export function isSearchMode(filters: SampleFilters): boolean {
  return Boolean(filters.q) || filters.minScore !== null;
}

export function samplesRequestPath(filters: SampleFilters, offset: number): string {
  if (isSearchMode(filters)) {
    const params = new URLSearchParams({ limit: String(SEARCH_CAP) });
    if (filters.q) params.set("q", filters.q);
    if (filters.verdict) params.set("verdict", filters.verdict);
    if (filters.minScore !== null) params.set("min_score", String(filters.minScore));
    return `/api/v1/search?${params.toString()}`;
  }
  const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(offset) });
  if (filters.verdict) params.set("verdict", filters.verdict);
  return `/api/v1/samples?${params.toString()}`;
}
