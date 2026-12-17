"use client";

import * as React from "react";
import Link from "next/link";
import { ListIcon } from "lucide-react";

import { PageHeader } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { strings } from "@/content/strings";
import { usePublicHealth } from "@/hooks/use-public-health";
import { useSampleWindow } from "@/hooks/use-sample-window";
import { formatNumber } from "@/lib/format";
import { SEARCH_CAP } from "@/lib/sample-filters";
import { useSession } from "@/lib/session";
import { subscribeSubmitEvents } from "@/lib/submit-queue";

import { OverviewKpis } from "./overview-kpis";
import { RecentSamplesPanel } from "./recent-samples";
import { ScoreDistributionPanel } from "./score-distribution";
import { SubmitPanel } from "./submit-panel";
import { TopFamiliesPanel } from "./top-families";
import { VerdictMixPanel } from "./verdict-mix";

/** States which samples the charts are computed from, e.g. "Latest 200 of 1,284 samples". */
function windowCaption(count: number | null, total: number | null): string {
  if (count === null) return "\u00a0";
  if (count < SEARCH_CAP || (total !== null && count >= total)) return strings.overview.windowAll(formatNumber(count));
  return total !== null
    ? strings.overview.windowLatest(formatNumber(count), formatNumber(total))
    : strings.overview.windowLatestNoTotal(formatNumber(count));
}

export function OverviewView() {
  const { canAnalyze } = useSession();
  const { health } = usePublicHealth();
  const { samples, error, refresh } = useSampleWindow();

  // New results change the list and the charts.
  React.useEffect(
    () =>
      subscribeSubmitEvents((event) => {
        if (event.type === "done") void refresh();
      }),
    [refresh]
  );

  const caption = windowCaption(samples ? samples.length : null, health ? health.stats.total_samples : null);

  return (
    <div className="space-y-6">
      <PageHeader
        title={strings.overview.title}
        description={strings.overview.description}
        actions={
          <Button variant="outline" asChild>
            <Link href="/samples">
              <ListIcon /> {strings.overview.browseSamples}
            </Link>
          </Button>
        }
      />

      <OverviewKpis samples={samples} />

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="flex min-w-0 flex-col gap-4">
          {canAnalyze && <SubmitPanel />}
          <RecentSamplesPanel samples={samples} error={error} onRetry={() => void refresh()} />
        </div>
        {/* Tablet: verdict mix and families stacked beside the histogram. Desktop: one column. */}
        <div className="grid min-w-0 content-start gap-4 md:grid-cols-2 xl:grid-cols-1">
          <VerdictMixPanel samples={samples} caption={caption} />
          <ScoreDistributionPanel
            samples={samples}
            caption={caption}
            className="md:col-start-2 md:row-span-2 md:row-start-1 xl:col-start-auto xl:row-span-1 xl:row-start-auto"
          />
          <TopFamiliesPanel samples={samples} caption={caption} />
        </div>
      </div>
    </div>
  );
}
