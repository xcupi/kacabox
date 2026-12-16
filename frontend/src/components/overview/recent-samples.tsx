"use client";

import Link from "next/link";
import { ArrowRightIcon, HistoryIcon, InboxIcon, RotateCwIcon, ServerCrashIcon } from "lucide-react";

import { Panel, PanelHeader, PanelTitle, ScoreMeter, VerdictBadge, VerdictIcon } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import type { SampleSummary } from "@/lib/api";
import { formatRelativeTime, formatTimestamp, truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/utils";

interface RecentSamplesPanelProps {
  samples: SampleSummary[] | null;
  error: string | null;
  onRetry: () => void;
  className?: string;
}

const ROWS = 8;

export function RecentSamplesPanel({ samples, error, onRetry, className }: RecentSamplesPanelProps) {
  const rows = samples?.slice(0, ROWS) ?? null;
  const now = new Date();

  return (
    <Panel className={cn("overflow-hidden", className)} aria-labelledby="recent-samples-title">
      <PanelHeader className="items-center">
        <PanelTitle id="recent-samples-title">
          <HistoryIcon aria-hidden /> {strings.overview.recent}
        </PanelTitle>
        <Button variant="ghost" size="sm" asChild className="-my-1 -mr-2 text-muted-foreground hover:text-foreground">
          <Link href="/samples">
            {strings.overview.viewAll} <ArrowRightIcon />
          </Link>
        </Button>
      </PanelHeader>

      {!rows && error ? (
        <Empty className="border-t border-glass-border py-10">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <ServerCrashIcon />
            </EmptyMedia>
            <EmptyTitle>{strings.overview.loadError}</EmptyTitle>
            <EmptyDescription>{error}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button variant="outline" size="sm" onClick={onRetry}>
              <RotateCwIcon /> {strings.actions.retry}
            </Button>
          </EmptyContent>
        </Empty>
      ) : !rows ? (
        <ul className="divide-y divide-white/[0.05] border-t border-glass-border" aria-busy="true">
          {Array.from({ length: 5 }, (_, i) => (
            <li key={i} className="flex items-center gap-3 px-5 py-3">
              <Skeleton className="h-6 w-24" />
              <div className="flex-1 space-y-1.5">
                <Skeleton className="h-3.5 w-2/5" />
                <Skeleton className="h-3 w-3/5" />
              </div>
              <Skeleton className="h-3 w-14" />
            </li>
          ))}
        </ul>
      ) : rows.length === 0 ? (
        <Empty className="border-t border-glass-border py-10">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <InboxIcon />
            </EmptyMedia>
            <EmptyTitle>{strings.empty.noSamples}</EmptyTitle>
            <EmptyDescription>{strings.empty.noSamplesHint}</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <ul className="divide-y divide-white/[0.05] border-t border-glass-border">
          {rows.map((s) => (
            <li key={s.sha256}>
              <Link
                href={`/sample/${s.sha256}`}
                className="group flex items-center gap-3 px-5 py-2.5 outline-none hover:bg-white/[0.03] focus-visible:bg-white/[0.05] focus-visible:ring-2 focus-visible:ring-ring/60 focus-visible:ring-inset"
              >
                <VerdictBadge verdict={s.verdict} className="hidden w-[6.5rem] sm:inline-flex" />
                <VerdictIcon verdict={s.verdict} label className="sm:hidden" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium text-foreground group-hover:text-primary">
                    {s.filename}
                  </span>
                  <span className="block truncate font-mono text-[11px] text-muted-foreground">
                    {truncateMiddle(s.sha256, 10, 10)}
                  </span>
                </span>
                <ScoreMeter score={s.threat_score} verdict={s.verdict} className="hidden sm:inline-flex" />
                <time
                  dateTime={s.last_analyzed}
                  title={formatTimestamp(s.last_analyzed)}
                  className="shrink-0 text-right text-xs text-muted-foreground sm:w-24"
                >
                  {formatRelativeTime(s.last_analyzed, now)}
                </time>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
