"use client";

import Link from "next/link";
import {
  CircleCheckIcon,
  CircleXIcon,
  ClockIcon,
  HistoryIcon,
  LoaderIcon,
  MonitorPlayIcon,
  PlayIcon,
  type LucideIcon,
} from "lucide-react";

import { Panel, PanelDescription, PanelHeader, PanelTitle } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { strings } from "@/content/strings";
import type { AnalysisRun } from "@/lib/api";
import { formatDuration, formatRelativeTime, formatTimestamp } from "@/lib/format";
import { OS_PROFILES, RUN_NETWORKS } from "@/lib/report";
import { cn } from "@/lib/utils";

const STATUS: Record<string, { icon: LucideIcon; className: string; spin?: boolean }> = {
  queued: { icon: ClockIcon, className: "border-unknown/35 bg-unknown/12 text-unknown" },
  running: { icon: LoaderIcon, className: "border-info/35 bg-info/12 text-info", spin: true },
  completed: { icon: CircleCheckIcon, className: "border-clean/35 bg-clean/12 text-clean" },
  failed: { icon: CircleXIcon, className: "border-malicious/35 bg-malicious/12 text-malicious" },
};

export function RunStatus({ status }: { status: string }) {
  const s = STATUS[status] ?? STATUS.queued;
  const Icon = s.icon;
  return (
    <span
      data-status={status}
      className={cn(
        "inline-flex h-6 items-center gap-1 rounded-md border px-2 text-xs font-medium capitalize",
        s.className,
      )}
    >
      <Icon className={cn("size-3.5", s.spin && "animate-spin motion-reduce:animate-none")} aria-hidden />
      {status}
    </span>
  );
}

function stageLabel(run: AnalysisRun): string {
  if (run.stage === "dynamic") {
    const mode = run.execution_mode === "batch" ? strings.report.modeBatch : strings.report.modeInteractive;
    return `${strings.report.stageDynamic} · ${mode}`;
  }
  return strings.report.stageStatic;
}

function runMessage(run: AnalysisRun): string | null {
  if (run.error_message) return run.error_message;
  const message = run.summary_json?.message;
  return run.stage === "dynamic" && typeof message === "string" ? message : null;
}

interface RunsTabProps {
  runs: AnalysisRun[];
  canAnalyze: boolean;
  onDetonate: () => void;
}

export function RunsTab({ runs, canAnalyze, onDetonate }: RunsTabProps) {
  const now = new Date();
  const dynamicRuns = runs.filter((r) => r.stage === "dynamic").length;

  return (
    <Panel className="overflow-hidden" aria-labelledby="runs-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="runs-title">
            <HistoryIcon aria-hidden /> {strings.report.runsTitle}
            <span className="font-normal text-muted-foreground">· {runs.length}</span>
          </PanelTitle>
          <PanelDescription>{strings.report.runsHint}</PanelDescription>
        </div>
        {canAnalyze && dynamicRuns > 0 && (
          <Button variant="outline" size="sm" onClick={onDetonate} className="-mt-1 shrink-0">
            <PlayIcon /> {strings.actions.detonate}
          </Button>
        )}
      </PanelHeader>

      {dynamicRuns === 0 && (
        <Empty className="border-y border-glass-border py-8">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <MonitorPlayIcon />
            </EmptyMedia>
            <EmptyTitle>{strings.report.runsEmpty}</EmptyTitle>
            <EmptyDescription>{strings.report.runsEmptyHint}</EmptyDescription>
          </EmptyHeader>
          {canAnalyze && (
            <EmptyContent>
              <Button onClick={onDetonate}>
                <PlayIcon /> {strings.actions.detonate}
              </Button>
            </EmptyContent>
          )}
        </Empty>
      )}

      {runs.length > 0 && (
        <>
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow className="border-glass-border hover:bg-transparent">
                  {[
                    strings.report.runStage,
                    strings.report.runGuest,
                    strings.report.runNetwork,
                    strings.report.runDuration,
                    strings.report.runStatus,
                    strings.report.runStarted,
                    strings.report.runBy,
                  ].map((label) => (
                    <TableHead
                      key={label}
                      className="h-10 px-3 text-[11px] font-medium tracking-wide text-muted-foreground uppercase first:pl-5"
                    >
                      {label}
                    </TableHead>
                  ))}
                  <TableHead className="w-36 pr-5">
                    <span className="sr-only">{strings.actions.openCockpit}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((run) => {
                  const message = runMessage(run);
                  return (
                    <TableRow key={run.id} className="border-white/[0.05] align-top hover:bg-white/[0.02]">
                      <TableCell className="py-2.5 pr-3 pl-5 whitespace-normal">
                        <span className="font-medium text-foreground">{stageLabel(run)}</span>
                        {message && (
                          <span className="mt-0.5 block max-w-sm text-xs text-muted-foreground">{message}</span>
                        )}
                      </TableCell>
                      <TableCell className="px-3 py-2.5 text-muted-foreground">
                        {OS_PROFILES[run.os_profile] ?? run.os_profile}
                      </TableCell>
                      <TableCell className="px-3 py-2.5 text-muted-foreground">
                        {RUN_NETWORKS[run.network_mode] ?? run.network_mode}
                      </TableCell>
                      <TableCell className="px-3 py-2.5 font-mono text-xs text-muted-foreground tabular-nums">
                        {run.duration_sec > 0 ? formatDuration(run.duration_sec) : "—"}
                      </TableCell>
                      <TableCell className="px-3 py-2.5">
                        <RunStatus status={run.status} />
                      </TableCell>
                      <TableCell className="px-3 py-2.5 text-xs text-muted-foreground">
                        <time dateTime={run.started_at} title={formatTimestamp(run.started_at)}>
                          {formatRelativeTime(run.started_at, now)}
                        </time>
                      </TableCell>
                      <TableCell
                        className="max-w-48 truncate px-3 py-2.5 text-xs text-muted-foreground"
                        title={run.submitted_by ?? undefined}
                      >
                        {run.submitted_by ?? "—"}
                      </TableCell>
                      <TableCell className="py-2 pr-5 pl-3 text-right">
                        {run.stage === "dynamic" && (
                          <Button variant="outline" size="sm" asChild>
                            <Link href={`/run/${run.id}/cockpit`}>
                              <MonitorPlayIcon /> {strings.actions.openCockpit}
                            </Link>
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>

          <ul className="divide-y divide-white/[0.05] md:hidden">
            {runs.map((run) => {
              const message = runMessage(run);
              return (
                <li key={run.id} className="space-y-2 px-4 py-3">
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-sm font-medium text-foreground">{stageLabel(run)}</span>
                    <RunStatus status={run.status} />
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {OS_PROFILES[run.os_profile] ?? run.os_profile} ·{" "}
                    {RUN_NETWORKS[run.network_mode] ?? run.network_mode}
                    {run.duration_sec > 0 && ` · ${formatDuration(run.duration_sec)}`} ·{" "}
                    <time dateTime={run.started_at}>{formatRelativeTime(run.started_at, now)}</time>
                  </p>
                  {message && <p className="text-xs text-muted-foreground">{message}</p>}
                  {run.stage === "dynamic" && (
                    <Button variant="outline" size="sm" asChild>
                      <Link href={`/run/${run.id}/cockpit`}>
                        <MonitorPlayIcon /> {strings.actions.openCockpit}
                      </Link>
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        </>
      )}
    </Panel>
  );
}
