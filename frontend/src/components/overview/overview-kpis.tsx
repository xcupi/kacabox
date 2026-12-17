"use client";

import { FlaskConicalIcon, GlobeIcon, HourglassIcon, ShieldCheckIcon, ShieldXIcon } from "lucide-react";

import { StatCard } from "@/components/kb";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import { usePublicHealth } from "@/hooks/use-public-health";
import type { SampleSummary } from "@/lib/api";
import { describeEgressMode } from "@/lib/egress";
import { formatNumber, formatPercent } from "@/lib/format";
import { SEARCH_CAP } from "@/lib/sample-filters";
import { countAnalyzedSince } from "@/lib/sample-stats";

const DAY_MS = 24 * 60 * 60 * 1000;

/** Headline numbers. Counters come from GET /health; the 24 h figure from the latest samples. */
export function OverviewKpis({ samples }: { samples: SampleSummary[] | null }) {
  const { health, loading } = usePublicHealth();
  const waiting = loading && !health;
  const stats = health?.stats;
  const egress = describeEgressMode(health?.network_mode);

  let last24h: React.ReactNode = <Skeleton className="h-3.5 w-36" />;
  if (samples) {
    const count = countAnalyzedSince(samples, Date.now() - DAY_MS);
    // The window is capped: if every row in it is from the last day, there may be more.
    const saturated = samples.length >= SEARCH_CAP && count === samples.length;
    last24h = strings.overview.analyzedSince(`${formatNumber(count)}${saturated ? "+" : ""}`);
  }

  const share =
    stats && stats.total_samples > 0 ? (stats.malicious_samples / stats.total_samples) * 100 : null;

  return (
    <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
      <StatCard
        label={strings.overview.kpiTotal}
        value={stats?.total_samples}
        icon={FlaskConicalIcon}
        loading={waiting}
        hint={last24h}
      />
      <StatCard
        label={strings.overview.kpiMalicious}
        value={stats?.malicious_samples}
        icon={ShieldXIcon}
        tone="malicious"
        loading={waiting}
        meter={
          stats && stats.total_samples > 0
            ? { value: stats.malicious_samples, max: stats.total_samples, label: strings.overview.maliciousShareLabel }
            : undefined
        }
        hint={share !== null ? strings.overview.maliciousShare(formatPercent(share, share > 0 && share < 1 ? 1 : 0)) : undefined}
      />
      <StatCard
        label={strings.overview.kpiQueued}
        value={stats?.queued_detonations}
        icon={HourglassIcon}
        loading={waiting}
        hint={stats ? (stats.queued_detonations > 0 ? strings.overview.queuedSome : strings.overview.queuedNone) : undefined}
      />
      <StatCard
        label={strings.overview.kpiEgress}
        value={health ? egress.short : null}
        icon={egress.realInternet ? GlobeIcon : ShieldCheckIcon}
        tone={health ? (egress.realInternet ? "suspicious" : "clean") : undefined}
        loading={waiting}
        hint={health ? (egress.realInternet ? strings.shell.realInternetWarning : strings.shell.offlineOnly) : undefined}
      />
    </div>
  );
}
