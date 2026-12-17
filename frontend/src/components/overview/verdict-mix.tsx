"use client";

import Link from "next/link";
import { ChevronRightIcon, ShieldHalfIcon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle, VerdictIcon } from "@/components/kb";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import type { SampleSummary } from "@/lib/api";
import { formatNumber, formatShare } from "@/lib/format";
import { verdictMix } from "@/lib/sample-stats";
import { cn } from "@/lib/utils";
import { TONE_CLASSES } from "@/lib/verdict";

interface VerdictMixPanelProps {
  samples: SampleSummary[] | null;
  caption: string;
  className?: string;
}

/**
 * One whole split by verdict: a thin segmented bar (no text) above the list
 * that carries every name, count and share. Each row filters the Samples page.
 * Verdict colors are status colors, so every row pairs the color with an icon and a word.
 */
export function VerdictMixPanel({ samples, caption, className }: VerdictMixPanelProps) {
  const mix = samples ? verdictMix(samples) : [];
  const rows = mix.filter((slice) => slice.verdict !== "unknown" || slice.count > 0);
  const total = samples?.length ?? 0;
  const summary = rows
    .map((r) => `${strings.verdict[r.verdict]} ${formatNumber(r.count)} (${formatShare(r.share)})`)
    .join(", ");

  return (
    <Panel className={className} aria-labelledby="verdict-mix-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="verdict-mix-title">
            <ShieldHalfIcon aria-hidden /> {strings.overview.verdictMix}
          </PanelTitle>
          <PanelDescription>{caption}</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-4">
        {!samples ? (
          <>
            <Skeleton className="h-2 w-full rounded-full" />
            <div className="space-y-2">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-7 w-full" />
              ))}
            </div>
          </>
        ) : (
          <>
            <div
              role="img"
              aria-label={total > 0 ? `${strings.overview.verdictMixLabel}: ${summary}` : strings.empty.noSamples}
              className={cn("flex h-2 w-full gap-[2px] overflow-hidden rounded-full", total === 0 && "bg-white/[0.06]")}
            >
              {mix
                .filter((slice) => slice.count > 0)
                .map((slice) => (
                  <Tooltip key={slice.verdict}>
                    <TooltipTrigger asChild>
                      <span
                        className={cn("h-full min-w-1 transition-opacity hover:opacity-80", TONE_CLASSES[slice.verdict].dot)}
                        style={{ flexGrow: slice.count, flexBasis: 0 }}
                      />
                    </TooltipTrigger>
                    <TooltipContent>
                      <span className="font-semibold tabular-nums">{formatNumber(slice.count)}</span>{" "}
                      <span className="opacity-80">
                        {strings.verdict[slice.verdict]} · {formatShare(slice.share)}
                      </span>
                    </TooltipContent>
                  </Tooltip>
                ))}
            </div>

            <ul className="-mx-2 space-y-0.5">
              {rows.map((row) => {
                const content = (
                  <>
                    <VerdictIcon verdict={row.verdict} />
                    <span className="flex-1 truncate text-sm text-foreground">{strings.verdict[row.verdict]}</span>
                    <span className="font-mono text-sm text-foreground tabular-nums">{formatNumber(row.count)}</span>
                    <span className="w-10 text-right font-mono text-xs text-muted-foreground tabular-nums">
                      {formatShare(row.share)}
                    </span>
                  </>
                );
                return (
                  <li key={row.verdict}>
                    {row.verdict === "unknown" ? (
                      <div className="flex items-center gap-3 px-2 py-1.5 pr-7">{content}</div>
                    ) : (
                      <Link
                        href={`/samples?verdict=${row.verdict}`}
                        className="group flex items-center gap-3 rounded-md px-2 py-1.5 outline-none hover:bg-white/[0.04] focus-visible:ring-[3px] focus-visible:ring-ring/50"
                      >
                        {content}
                        <ChevronRightIcon
                          className="size-3.5 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100"
                          aria-hidden
                        />
                      </Link>
                    )}
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </PanelContent>
    </Panel>
  );
}
