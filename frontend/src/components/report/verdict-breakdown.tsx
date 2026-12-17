import Link from "next/link";
import { GaugeIcon, InfoIcon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle, SeverityIcon } from "@/components/kb";
import { strings } from "@/content/strings";
import { SCORE_THRESHOLDS, type VerdictExplanation } from "@/lib/report";
import { cn } from "@/lib/utils";
import { TONE_CLASSES } from "@/lib/verdict";

/**
 * How the score was built: a 0–100 scale split by indicator severity (status
 * colors, each with an icon and a label in the rows below), the scoring
 * thresholds as dashed reference lines, and the biggest contributors.
 */
export function VerdictBreakdown({ explanation }: { explanation: VerdictExplanation }) {
  const { contributions, rawScore, indicatorScore, hasMaliciousIndicator, top } = explanation;
  const scale = Math.max(100, rawScore);
  const thresholds = [
    { at: SCORE_THRESHOLDS.suspicious, show: true },
    { at: SCORE_THRESHOLDS.maliciousWithIndicator, show: hasMaliciousIndicator },
    { at: SCORE_THRESHOLDS.malicious, show: true },
  ].filter((t) => t.show);
  const summary = contributions
    .filter((c) => c.weight > 0)
    .map((c) => `${strings.severity[c.severity]} +${c.weight}`)
    .join(", ");

  return (
    <Panel aria-labelledby="verdict-breakdown-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="verdict-breakdown-title">
            <GaugeIcon aria-hidden /> {strings.report.verdictBreakdown}
          </PanelTitle>
          <PanelDescription>{strings.report.verdictBreakdownHint}</PanelDescription>
        </div>
        <div className="shrink-0 text-right whitespace-nowrap">
          <span className="text-2xl font-semibold tracking-tight text-foreground">{indicatorScore}</span>
          <span className="text-sm text-muted-foreground"> / 100</span>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-5">
        {!explanation.matchesIndicators && (
          <p className="flex gap-2.5 rounded-lg border border-glass-border bg-white/[0.03] p-3 text-sm text-muted-foreground">
            <InfoIcon className="mt-0.5 size-4 shrink-0 text-info" aria-hidden />
            <span>
              {strings.report.storedVerdict(strings.verdict[explanation.verdict], explanation.score)}{" "}
              {explanation.raisedBy?.sha256 ? (
                <>
                  {strings.report.inheritedFrom}{" "}
                  <Link
                    href={`/sample/${explanation.raisedBy.sha256}`}
                    className="font-mono text-primary underline-offset-4 hover:underline"
                  >
                    {explanation.raisedBy.filename}
                  </Link>
                  .
                </>
              ) : (
                explanation.sentence
              )}
            </span>
          </p>
        )}
        <figure className="m-0">
          <div className="relative">
            <div
              role="img"
              aria-label={`${strings.report.scoreFromIndicators}: ${indicatorScore} of 100${summary ? ` (${summary})` : ""}`}
              className="flex h-3 w-full gap-[2px] overflow-hidden rounded-full bg-white/[0.06]"
            >
              {contributions
                .filter((c) => c.weight > 0)
                .map((c) => (
                  <span
                    key={c.severity}
                    className={cn("h-full", TONE_CLASSES[c.severity].dot)}
                    style={{ width: `${(c.weight / scale) * 100}%` }}
                  />
                ))}
            </div>
            {thresholds.map((t) => (
              <div
                key={t.at}
                aria-hidden
                className="pointer-events-none absolute -top-1 -bottom-1 border-l-[1.5px] border-dashed border-foreground/55"
                style={{ left: `${t.at}%` }}
              />
            ))}
          </div>
          <div className="relative mt-1.5 h-4 font-mono text-[10px] text-muted-foreground tabular-nums" aria-hidden>
            <span className="absolute left-0">0</span>
            {thresholds.map((t) => (
              <span key={t.at} className="absolute -translate-x-1/2" style={{ left: `${t.at}%` }}>
                {t.at}
              </span>
            ))}
            <span className="absolute right-0">100</span>
          </div>
          <figcaption className="mt-1 text-[11px] leading-4 text-muted-foreground">
            {strings.report.thresholdSuspicious}
            {hasMaliciousIndicator && <> · {strings.report.thresholdMaliciousWithIndicator}</>} ·{" "}
            {strings.report.thresholdMalicious}
          </figcaption>
        </figure>

        <ul className="divide-y divide-white/[0.05] rounded-lg border border-white/[0.06]">
          {contributions.map((c) => (
            <li key={c.severity} className="flex items-center gap-3 px-3 py-2">
              {/* Empty rows are dimmed through the icon and text color only, so the text keeps 4.5:1. */}
              <span className={cn("flex", c.count === 0 && "opacity-50")}>
                <SeverityIcon severity={c.severity} />
              </span>
              <span className={cn("flex-1 text-sm", c.count === 0 ? "text-muted-foreground" : "text-foreground")}>
                {strings.severity[c.severity]}{" "}
                <span className="text-muted-foreground">· {strings.report.indicatorCount(c.count)}</span>
              </span>
              <span
                className={cn(
                  "font-mono text-sm tabular-nums",
                  c.count === 0 ? "text-muted-foreground" : "text-foreground",
                )}
              >
                +{c.weight}
              </span>
            </li>
          ))}
          <li className="flex items-center gap-3 bg-white/[0.02] px-3 py-2">
            <span className="flex-1 text-sm font-medium text-foreground">{strings.report.scoreFromIndicators}</span>
            <span className="font-mono text-sm font-semibold text-foreground tabular-nums">= {indicatorScore}</span>
          </li>
        </ul>
        {rawScore > 100 && <p className="-mt-3 text-xs text-muted-foreground">{strings.report.rawCapped(rawScore)}</p>}

        {/* With only a few indicators the list below already says it all. */}
        {top.length > 0 && contributions.reduce((n, c) => n + c.count, 0) > 3 && (
          <div>
            <h3 className="mb-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">
              {strings.report.topContributors}
            </h3>
            <ol className="space-y-1.5">
              {top.map((ind) => (
                <li key={ind.id} className="flex items-start gap-2.5 text-sm">
                  <SeverityIcon severity={ind.severity} className="mt-0.5" />
                  <span className="min-w-0 flex-1 text-foreground">{ind.title}</span>
                  <span className="font-mono text-xs text-muted-foreground tabular-nums">+{ind.score_weight}</span>
                </li>
              ))}
            </ol>
          </div>
        )}
      </PanelContent>
    </Panel>
  );
}
