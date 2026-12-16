"use client";

import * as React from "react";
import { ChartNoAxesColumnIcon, Table2Icon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import type { SampleSummary } from "@/lib/api";
import { formatNumber, formatShare } from "@/lib/format";
import { niceTicks, scoreHistogram, type ScoreBin } from "@/lib/sample-stats";
import { cn } from "@/lib/utils";

/** Backend scoring thresholds (backend/app/services/scoring.py). */
const THRESHOLDS = [
  { at: 20, label: strings.overview.thresholdSuspicious },
  { at: 60, label: strings.overview.thresholdMalicious },
] as const;

const X_TICKS = [0, 20, 40, 60, 80, 100] as const;

interface ScoreDistributionPanelProps {
  samples: SampleSummary[] | null;
  caption: string;
  className?: string;
}

/** Histogram of threat scores (10-point bands) with the scoring thresholds, plus a table view. */
export function ScoreDistributionPanel({ samples, caption, className }: ScoreDistributionPanelProps) {
  const [asTable, setAsTable] = React.useState(false);
  const total = samples?.length ?? 0;
  const bins = samples ? scoreHistogram(samples) : null;

  return (
    <Panel className={className} aria-labelledby="score-distribution-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="score-distribution-title">
            <ChartNoAxesColumnIcon aria-hidden /> {strings.overview.scoreDistribution}
          </PanelTitle>
          <PanelDescription>{caption}</PanelDescription>
        </div>
        {total > 0 && (
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-pressed={asTable}
                aria-label={strings.overview.showTable}
                onClick={() => setAsTable((v) => !v)}
                className="-mt-1 -mr-2 text-muted-foreground aria-pressed:bg-white/[0.08] aria-pressed:text-foreground"
              >
                <Table2Icon />
              </Button>
            </TooltipTrigger>
            <TooltipContent>{asTable ? strings.overview.showChart : strings.overview.showTable}</TooltipContent>
          </Tooltip>
        )}
      </PanelHeader>
      <PanelContent>
        {!bins ? (
          <Skeleton className="h-52 w-full" />
        ) : total === 0 ? (
          <p className="py-12 text-center text-sm text-muted-foreground">{strings.empty.noSamples}</p>
        ) : asTable ? (
          <ScoreTable bins={bins} total={total} />
        ) : (
          <>
            <ScoreHistogram bins={bins} total={total} />
            <p className="mt-3 text-[11px] leading-4 text-muted-foreground">{strings.overview.thresholdNote}</p>
          </>
        )}
      </PanelContent>
    </Panel>
  );
}

function ScoreHistogram({ bins, total }: { bins: ScoreBin[]; total: number }) {
  const max = Math.max(...bins.map((b) => b.count));
  const ticks = niceTicks(max);
  const top = ticks[ticks.length - 1];
  const peak = bins.findIndex((b) => b.count === max);

  const [active, setActive] = React.useState(Math.max(0, peak));
  const refs = React.useRef<Array<HTMLDivElement | null>>([]);

  function onKeyDown(event: React.KeyboardEvent, index: number) {
    let next = index;
    if (event.key === "ArrowRight") next = Math.min(bins.length - 1, index + 1);
    else if (event.key === "ArrowLeft") next = Math.max(0, index - 1);
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = bins.length - 1;
    else return;
    event.preventDefault();
    setActive(next);
    refs.current[next]?.focus();
  }

  return (
    <figure className="m-0 pl-8">
      {/* Threshold names sit above the plot so they never collide with bars. */}
      <div className="relative h-5" aria-hidden>
        {THRESHOLDS.map((t) => (
          <span
            key={t.at}
            className="absolute bottom-1 pl-1.5 text-[10px] leading-none whitespace-nowrap text-muted-foreground"
            style={{ left: `${t.at}%` }}
          >
            {t.label}
          </span>
        ))}
      </div>

      <div className="relative h-36">
        {ticks.map((tick) => (
          <div
            key={tick}
            aria-hidden
            className={cn("absolute inset-x-0 border-t", tick === 0 ? "border-white/20" : "border-white/[0.06]")}
            style={{ bottom: `${(tick / top) * 100}%` }}
          >
            <span className="absolute -left-8 w-6 -translate-y-1/2 text-right font-mono text-[10px] text-muted-foreground tabular-nums">
              {formatNumber(tick)}
            </span>
          </div>
        ))}

        <div role="list" aria-label={strings.overview.scoreDistribution} className="absolute inset-0 flex">
          {bins.map((bin, i) => {
            const height = (bin.count / top) * 100;
            return (
              <Tooltip key={bin.lo}>
                <TooltipTrigger asChild>
                  <div
                    ref={(el) => {
                      refs.current[i] = el;
                    }}
                    role="listitem"
                    tabIndex={i === active ? 0 : -1}
                    aria-label={strings.overview.binLabel(bin.lo, bin.hi, bin.count)}
                    onKeyDown={(e) => onKeyDown(e, i)}
                    onFocus={() => setActive(i)}
                    className="group relative flex h-full flex-1 items-end justify-center rounded-sm px-[2px] outline-none focus-visible:bg-white/[0.04] focus-visible:ring-2 focus-visible:ring-ring/60"
                  >
                    <div
                      className="w-full max-w-6 rounded-t-[4px] bg-chart-1 transition-colors group-hover:bg-primary group-focus-visible:bg-primary"
                      style={{ height: `${height}%`, minHeight: bin.count > 0 ? 2 : 0 }}
                    />
                    {i === peak && bin.count > 0 && (
                      <span
                        aria-hidden
                        className="absolute font-mono text-[10px] leading-none text-foreground tabular-nums"
                        style={{ bottom: `calc(${height}% + 4px)` }}
                      >
                        {formatNumber(bin.count)}
                      </span>
                    )}
                  </div>
                </TooltipTrigger>
                <TooltipContent side="top">
                  <span className="font-semibold tabular-nums">
                    {formatNumber(bin.count)} {bin.count === 1 ? "sample" : "samples"}
                  </span>{" "}
                  <span className="opacity-80">
                    · {strings.overview.scoreRange} {bin.lo}–{bin.hi} · {formatShare(bin.count / total)}
                  </span>
                </TooltipContent>
              </Tooltip>
            );
          })}
        </div>

        {THRESHOLDS.map((t) => (
          <div
            key={t.at}
            aria-hidden
            className="pointer-events-none absolute -top-5 bottom-0 border-l-[1.5px] border-dashed border-muted-foreground/70"
            style={{ left: `${t.at}%` }}
          />
        ))}
      </div>

      <div className="relative h-5" aria-hidden>
        {X_TICKS.map((v) => (
          <span
            key={v}
            className={cn(
              "absolute top-1.5 font-mono text-[10px] leading-none text-muted-foreground tabular-nums",
              v === 100 ? "-translate-x-full" : v > 0 && "-translate-x-1/2"
            )}
            style={{ left: `${v}%` }}
          >
            {v}
          </span>
        ))}
      </div>
      <figcaption className="text-center text-[11px] text-muted-foreground">{strings.overview.scoreRange}</figcaption>
    </figure>
  );
}

function ScoreTable({ bins, total }: { bins: ScoreBin[]; total: number }) {
  return (
    <table className="w-full text-sm">
      <caption className="sr-only">{strings.overview.scoreDistribution}</caption>
      <thead>
        <tr className="border-b border-glass-border text-[11px] tracking-wide text-muted-foreground uppercase">
          <th scope="col" className="py-1.5 text-left font-medium">
            {strings.overview.scoreRange}
          </th>
          <th scope="col" className="py-1.5 text-right font-medium">
            {strings.overview.samplesCount}
          </th>
          <th scope="col" className="py-1.5 text-right font-medium">
            {strings.overview.share}
          </th>
        </tr>
      </thead>
      <tbody>
        {bins.map((bin) => (
          <tr key={bin.lo} className="border-b border-white/[0.04] last:border-0">
            <td className="py-1.5 font-mono text-xs text-foreground">
              {bin.lo}–{bin.hi}
            </td>
            <td className="py-1.5 text-right font-mono text-xs text-foreground tabular-nums">{formatNumber(bin.count)}</td>
            <td className="py-1.5 text-right font-mono text-xs text-muted-foreground tabular-nums">
              {formatShare(bin.count / total)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
