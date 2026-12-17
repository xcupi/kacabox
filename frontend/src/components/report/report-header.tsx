"use client";

import Link from "next/link";
import { BugIcon, FileCodeIcon } from "lucide-react";

import { CopyableValue, Panel, ScoreRing, VerdictBadge, VerdictIcon } from "@/components/kb";
import { Badge } from "@/components/ui/badge";
import { Separator } from "@/components/ui/separator";
import { strings } from "@/content/strings";
import type { SampleOverview } from "@/lib/api";
import { formatBytes, formatRelativeTime, formatTimestamp } from "@/lib/format";
import type { VerdictExplanation } from "@/lib/report";
import { cn } from "@/lib/utils";

const STRIP: Record<VerdictExplanation["verdict"], string> = {
  malicious: "border-malicious/20 bg-malicious/[0.06]",
  suspicious: "border-suspicious/20 bg-suspicious/[0.06]",
  clean: "border-clean/20 bg-clean/[0.05]",
  unknown: "border-glass-border bg-white/[0.02]",
};

interface ReportHeaderProps {
  data: SampleOverview;
  explanation: VerdictExplanation;
  actions: React.ReactNode;
}

/** Verdict hero, identity, hashes and the one-line "why" for the sample report. */
export function ReportHeader({ data, explanation, actions }: ReportHeaderProps) {
  const now = new Date();
  const verdictLabel = strings.verdict[explanation.verdict];
  const raised = explanation.raisedBy;

  return (
    <Panel className="overflow-hidden" aria-labelledby="report-title">
      <div className="flex flex-col gap-5 p-5 lg:flex-row lg:items-start lg:justify-between">
        <div className="flex min-w-0 items-start gap-4">
          <ScoreRing score={data.threat_score} verdict={data.verdict} size={76} strokeWidth={7} />
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <VerdictBadge verdict={data.verdict} size="md" />
              {data.malware_family && (
                <Badge variant="outline" className="h-7 rounded-md border-white/15 bg-white/[0.06] font-medium">
                  <BugIcon className="text-muted-foreground" /> {data.malware_family}
                </Badge>
              )}
              <Badge variant="outline" className="h-7 max-w-full rounded-md font-normal text-muted-foreground">
                <FileCodeIcon /> <span className="truncate">{data.file_type || "Unknown type"}</span>
              </Badge>
            </div>
            <h1 id="report-title" className="text-xl font-semibold tracking-tight break-all text-foreground">
              {data.filename}
            </h1>
            <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted-foreground">
              <div className="flex gap-1.5">
                <dt>{strings.report.size}</dt>
                <dd className="font-mono text-foreground tabular-nums">{formatBytes(data.file_size)}</dd>
              </div>
              <div className="flex gap-1.5">
                <dt>{strings.report.entropy}</dt>
                <dd className="font-mono text-foreground tabular-nums">{Number(data.entropy).toFixed(2)}</dd>
              </div>
              <div className="flex gap-1.5">
                <dt>{strings.report.firstSeen}</dt>
                <dd className="text-foreground">
                  <time dateTime={data.first_seen} title={formatTimestamp(data.first_seen)}>
                    {formatRelativeTime(data.first_seen, now)}
                  </time>
                </dd>
              </div>
              <div className="flex gap-1.5">
                <dt>{strings.report.lastAnalyzed}</dt>
                <dd className="text-foreground">
                  <time dateTime={data.last_analyzed} title={formatTimestamp(data.last_analyzed)}>
                    {formatRelativeTime(data.last_analyzed, now)}
                  </time>
                </dd>
              </div>
            </dl>
          </div>
        </div>
        {actions}
      </div>

      <Separator className="bg-glass-border" />
      <div className="grid gap-x-8 gap-y-2.5 px-5 py-4 md:grid-cols-2">
        <CopyableValue label="SHA-256" value={data.sha256} truncate={{ head: 18, tail: 18 }} />
        <CopyableValue label="SHA-1" value={data.sha1} truncate={{ head: 14, tail: 14 }} />
        {/* 32-char hashes fit in full on desktop; truncate keeps them on one line on phones. */}
        <CopyableValue label="MD5" value={data.md5} truncate={{ head: 16, tail: 16 }} />
        {data.imphash ? (
          <CopyableValue label="Imphash" value={data.imphash} truncate={{ head: 16, tail: 16 }} />
        ) : (
          <div className="flex items-center gap-2">
            <span className="w-16 shrink-0 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
              Imphash
            </span>
            <span className="text-xs text-muted-foreground">{strings.report.notPe}</span>
          </div>
        )}
      </div>

      <div className={cn("flex items-start gap-3 border-t px-5 py-3 text-sm", STRIP[explanation.verdict])}>
        <VerdictIcon verdict={explanation.verdict} className="mt-0.5" />
        <p className="text-muted-foreground">
          <span className="font-medium text-foreground">{strings.report.whyVerdict(verdictLabel)} </span>
          {raised && raised.sha256 ? (
            <>
              Raised by the extracted file{" "}
              <Link
                href={`/sample/${raised.sha256}`}
                className="font-mono text-primary underline-offset-4 hover:underline"
              >
                {raised.filename}
              </Link>{" "}
              ({strings.verdict[raised.verdict]}). An archive takes the verdict of its most severe file; its own
              indicators score {explanation.indicatorScore}.
            </>
          ) : (
            explanation.sentence
          )}
        </p>
      </div>
    </Panel>
  );
}
