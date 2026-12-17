"use client";

import Link from "next/link";
import { BugIcon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle } from "@/components/kb";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import type { SampleSummary } from "@/lib/api";
import { formatNumber } from "@/lib/format";
import { topFamilies } from "@/lib/sample-stats";

interface TopFamiliesPanelProps {
  samples: SampleSummary[] | null;
  caption: string;
  className?: string;
}

/** Ranked bars (one hue, one baseline, largest first). Each row searches the Samples page for that family. */
export function TopFamiliesPanel({ samples, caption, className }: TopFamiliesPanelProps) {
  const families = samples ? topFamilies(samples, 5) : null;
  const max = families && families.length > 0 ? families[0].count : 0;

  return (
    <Panel className={className} aria-labelledby="top-families-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="top-families-title">
            <BugIcon aria-hidden /> {strings.overview.topFamilies}
          </PanelTitle>
          <PanelDescription>{caption}</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent>
        {!families ? (
          <div className="space-y-2">
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-7 w-full" />
            ))}
          </div>
        ) : families.length === 0 ? (
          <p className="py-4 text-sm text-muted-foreground">{strings.overview.noFamilies}</p>
        ) : (
          <ul className="-mx-2 space-y-0.5" aria-label={strings.overview.topFamilies}>
            {families.map((family) => (
              <li key={family.name}>
                <Link
                  href={`/samples?q=${encodeURIComponent(family.name)}`}
                  aria-label={`${family.name}: ${family.count} ${family.count === 1 ? "sample" : "samples"}`}
                  className="group grid grid-cols-[minmax(0,9rem)_minmax(0,1fr)_2.5rem] items-center gap-3 rounded-md px-2 py-1.5 outline-none hover:bg-white/[0.04] focus-visible:ring-[3px] focus-visible:ring-ring/50"
                >
                  <span className="truncate text-sm text-foreground" title={family.name}>
                    {family.name}
                  </span>
                  <span className="flex h-2 items-center" aria-hidden>
                    <span
                      className="block h-2 rounded-r-[4px] bg-chart-1 transition-colors group-hover:bg-primary group-focus-visible:bg-primary"
                      style={{ width: `${(family.count / max) * 100}%`, minWidth: 4 }}
                    />
                  </span>
                  <span className="text-right font-mono text-xs text-foreground tabular-nums">
                    {formatNumber(family.count)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </PanelContent>
    </Panel>
  );
}
