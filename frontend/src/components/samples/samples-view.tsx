"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { InboxIcon, RotateCwIcon, SearchXIcon, ServerCrashIcon, UploadCloudIcon, XIcon } from "lucide-react";

import { PageHeader, Panel } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { usePublicHealth } from "@/hooks/use-public-health";
import { apiFetch, type SampleSummary } from "@/lib/api";
import { formatNumber } from "@/lib/format";
import {
  hasActiveFilters,
  isSearchMode,
  PAGE_SIZE,
  parseSampleFilters,
  SEARCH_CAP,
  sampleFiltersToSearch,
  samplesRequestPath,
  type SampleFilters,
} from "@/lib/sample-filters";
import { useSession } from "@/lib/session";
import { requestSubmitFocus } from "@/lib/submit-queue";

import { SamplesFilters } from "./samples-filters";
import { DEFAULT_SORT, SamplesTable, sortSamples, type SortState } from "./samples-table";

interface ListState {
  rows: SampleSummary[] | null;
  error: string | null;
  loading: boolean;
  loadingMore: boolean;
  hasMore: boolean;
  /** Search mode returned the maximum number of rows. */
  capped: boolean;
}

const INITIAL: ListState = { rows: null, error: null, loading: true, loadingMore: false, hasMore: false, capped: false };

function mergeUnique(current: SampleSummary[], next: SampleSummary[]): SampleSummary[] {
  const seen = new Set(current.map((s) => s.sha256));
  return [...current, ...next.filter((s) => !seen.has(s.sha256))];
}

export function SamplesView() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const { canAnalyze } = useSession();
  const { health } = usePublicHealth();

  const filters = React.useMemo(() => parseSampleFilters(searchParams), [searchParams]);
  const filtersKey = sampleFiltersToSearch(filters);
  const searchMode = isSearchMode(filters);

  const [state, setState] = React.useState<ListState>(INITIAL);
  const [sort, setSort] = React.useState<SortState>(DEFAULT_SORT);
  const [reload, setReload] = React.useState(0);
  const moreController = React.useRef<AbortController | null>(null);

  const latestFilters = React.useRef(filters);
  React.useEffect(() => {
    latestFilters.current = filters;
  }, [filters]);

  const updateFilters = React.useCallback(
    (changes: Partial<SampleFilters>) => {
      const next = { ...latestFilters.current, ...changes };
      latestFilters.current = next;
      router.replace(`${pathname}${sampleFiltersToSearch(next)}`, { scroll: false });
    },
    [router, pathname]
  );

  const clearFilters = React.useCallback(() => {
    latestFilters.current = { q: "", verdict: null, minScore: null };
    router.replace(pathname, { scroll: false });
  }, [router, pathname]);

  // First page for the current filters. Older rows stay visible (dimmed) while it loads.
  React.useEffect(() => {
    const controller = new AbortController();
    moreController.current?.abort();
    setState((s) => ({ ...s, loading: true, loadingMore: false, error: null }));
    const current = parseSampleFilters(new URLSearchParams(filtersKey));
    apiFetch<SampleSummary[]>(samplesRequestPath(current, 0), { signal: controller.signal })
      .then((rows) => {
        if (controller.signal.aborted) return;
        const search = isSearchMode(current);
        setState({
          rows,
          error: null,
          loading: false,
          loadingMore: false,
          hasMore: !search && rows.length === PAGE_SIZE,
          capped: search && rows.length >= SEARCH_CAP,
        });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setState((s) => ({ ...s, loading: false, error: err instanceof Error ? err.message : strings.samplesPage.loadError }));
      });
    return () => controller.abort();
  }, [filtersKey, reload]);

  const loadMore = React.useCallback(() => {
    if (!state.rows || state.loadingMore) return;
    const controller = new AbortController();
    moreController.current?.abort();
    moreController.current = controller;
    setState((s) => ({ ...s, loadingMore: true }));
    apiFetch<SampleSummary[]>(samplesRequestPath(filters, state.rows.length), { signal: controller.signal })
      .then((page) => {
        if (controller.signal.aborted) return;
        setState((s) => ({
          ...s,
          rows: mergeUnique(s.rows ?? [], page),
          loadingMore: false,
          hasMore: page.length === PAGE_SIZE,
        }));
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setState((s) => ({ ...s, loadingMore: false, error: err instanceof Error ? err.message : strings.samplesPage.loadError }));
      });
  }, [filters, state.rows, state.loadingMore]);

  const sorted = React.useMemo(() => (state.rows ? sortSamples(state.rows, sort) : null), [state.rows, sort]);
  const active = hasActiveFilters(filters);
  const shown = state.rows?.length ?? 0;

  // Totals are only known for unfiltered browsing (from /health counters).
  let total: number | null = null;
  if (!searchMode && health) {
    if (!filters.verdict) total = health.stats.total_samples;
    else if (filters.verdict === "malicious") total = health.stats.malicious_samples;
  }
  const countLabel =
    total !== null && total >= shown
      ? strings.samplesPage.showingOf(formatNumber(shown), formatNumber(total))
      : strings.samplesPage.showing(formatNumber(shown));
  const sortedWithinLoaded = state.hasMore && (sort.key !== DEFAULT_SORT.key || sort.dir !== DEFAULT_SORT.dir);

  return (
    <div className="space-y-6">
      <PageHeader
        title={strings.samplesPage.title}
        description={strings.samplesPage.description}
        actions={
          canAnalyze && (
            <Button asChild>
              <Link href="/#submit" onClick={requestSubmitFocus}>
                <UploadCloudIcon /> {strings.nav.submitSample}
              </Link>
            </Button>
          )
        }
      />

      <SamplesFilters filters={filters} onChange={updateFilters} onClear={clearFilters} />

      <Panel className="overflow-hidden">
        {state.error && !state.rows ? (
          <Empty className="py-14">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <ServerCrashIcon />
              </EmptyMedia>
              <EmptyTitle>{strings.samplesPage.loadError}</EmptyTitle>
              <EmptyDescription>{state.error}</EmptyDescription>
            </EmptyHeader>
            <EmptyContent>
              <Button variant="outline" onClick={() => setReload((n) => n + 1)}>
                <RotateCwIcon /> {strings.actions.retry}
              </Button>
            </EmptyContent>
          </Empty>
        ) : state.rows && state.rows.length === 0 && !state.loading ? (
          active ? (
            <Empty className="py-14">
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <SearchXIcon />
                </EmptyMedia>
                <EmptyTitle>{strings.empty.noResults}</EmptyTitle>
                <EmptyDescription>{strings.empty.noResultsHint}</EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button variant="outline" onClick={clearFilters}>
                  <XIcon /> {strings.actions.clearFilters}
                </Button>
              </EmptyContent>
            </Empty>
          ) : (
            <Empty className="py-14">
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <InboxIcon />
                </EmptyMedia>
                <EmptyTitle>{strings.empty.noSamples}</EmptyTitle>
                <EmptyDescription>{strings.empty.noSamplesHint}</EmptyDescription>
              </EmptyHeader>
              {canAnalyze && (
                <EmptyContent>
                  <Button asChild>
                    <Link href="/#submit" onClick={requestSubmitFocus}>
                      <UploadCloudIcon /> {strings.nav.submitSample}
                    </Link>
                  </Button>
                </EmptyContent>
              )}
            </Empty>
          )
        ) : (
          <>
            <SamplesTable
              rows={sorted}
              sort={sort}
              onSortChange={setSort}
              busy={state.loading && state.rows !== null}
            />
            {state.rows && (
              <div className="flex flex-col gap-3 border-t border-glass-border px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="space-y-0.5 text-xs text-muted-foreground" aria-live="polite">
                  <p>{countLabel}</p>
                  {state.capped && <p>{strings.samplesPage.capNote}</p>}
                  {sortedWithinLoaded && <p>{strings.samplesPage.sortedWithinLoaded}</p>}
                  {state.error && <p className="text-destructive">{state.error}</p>}
                </div>
                {state.hasMore && (
                  <Button variant="outline" size="sm" onClick={loadMore} disabled={state.loadingMore}>
                    {state.loadingMore && <Spinner />} {strings.actions.loadMore}
                  </Button>
                )}
              </div>
            )}
          </>
        )}
      </Panel>
    </div>
  );
}
