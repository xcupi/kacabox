"use client";

import * as React from "react";
import Link from "next/link";
import {
  ClockAlertIcon,
  DownloadIcon,
  EllipsisIcon,
  FileTextIcon,
  GlobeIcon,
  InfoIcon,
  LayoutPanelLeftIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SquareIcon,
  TimerIcon,
  TimerResetIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Panel, StatusDot, VerdictBadge, type StatusKind } from "@/components/kb";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Spinner } from "@/components/ui/spinner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import { usePublicHealth } from "@/hooks/use-public-health";
import { apiFetch } from "@/lib/api";
import { isRealInternet } from "@/lib/detonation";
import { downloadBlob, fetchFile } from "@/lib/download";
import { apiTime, formatDuration } from "@/lib/format";
import { OS_PROFILES, RUN_NETWORKS } from "@/lib/report";
import { cn } from "@/lib/utils";

import { formatCountdown, formatExtend } from "./format";
import { LAYOUT_ORDER, LAYOUT_PRESETS, type LayoutPreset } from "./layout";
import type { CockpitSnapshot, SessionPhase } from "./types";
import { secondsLeft, useNow, type LinkState } from "./use-cockpit";

const S = strings.cockpit;
const EXTEND_OPTIONS = [30, 60, 120, 300];

interface SessionBarProps {
  snap: CockpitSnapshot;
  phase: SessionPhase;
  link: LinkState;
  canAnalyze: boolean;
  onChanged: () => void;
  onOpenDetails: () => void;
  /** Desktop layout only: apply a pane size preset (single-click alternative to dragging). */
  onLayout?: (preset: LayoutPreset) => void;
}

/** Sample identity, run facts, live state, countdown and session controls. */
export function SessionBar({ snap, phase, link, canAnalyze, onChanged, onOpenDetails, onLayout }: SessionBarProps) {
  const { run } = snap;
  const { health } = usePublicHealth();
  const [busy, setBusy] = React.useState<string | null>(null);
  const [confirm, setConfirm] = React.useState<"reboot" | "stop" | null>(null);

  const controllable = canAnalyze && (phase === "live" || phase === "overtime" || phase === "starting");
  // POST /sync-cape reads the task id from summary_json, so offer it only when that is set.
  const capeTask = run.summary_json?.cape_task_id as string | number | null | undefined;
  const canSyncCape = canAnalyze && run.execution_mode !== "interactive" && capeTask !== null && capeTask !== undefined;

  async function act(key: string, path: string, body: unknown, done: string) {
    setBusy(key);
    try {
      await apiFetch(`/api/v1/runs/${encodeURIComponent(run.id)}/${path}`, {
        method: "POST",
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      toast.success(done);
      onChanged();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setBusy(null);
    }
  }

  async function exportBundle() {
    setBusy("export");
    try {
      const blob = await fetchFile(`/api/v1/runs/${encodeURIComponent(run.id)}/export/bundle`);
      downloadBlob(blob, `kacabox_run_${run.id.slice(0, 8)}.zip`);
      toast.success(S.exportBundleDone);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setBusy(null);
    }
  }

  async function syncCape() {
    setBusy("cape");
    try {
      const res = await apiFetch<{ synced?: boolean; cape_status?: string; error?: string; ok?: boolean }>(
        `/api/v1/runs/${encodeURIComponent(run.id)}/sync-cape`,
        { method: "POST" },
      );
      if (res.synced) {
        toast.success(S.capeImported);
        onChanged();
      } else if (res.cape_status) {
        toast.info(S.capeNotReady(res.cape_status));
      } else {
        toast.error(res.error ?? S.capeError);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setBusy(null);
    }
  }

  const realInternet = isRealInternet(run.network_mode);

  return (
    <Panel className="gap-4 p-4 sm:p-5 lg:flex-row lg:items-center lg:justify-between">
      <div className="grid min-w-0 gap-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <VerdictBadge verdict={snap.verdict} />
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            <span className="text-foreground">{snap.threat_score}</span>/100
          </span>
          {snap.malware_family && (
            <span className="rounded-md border border-glass-border px-1.5 py-0.5 text-xs text-muted-foreground">
              {snap.malware_family}
            </span>
          )}
          <LinkIndicator link={link} phase={phase} />
        </div>
        <h1 className="min-w-0 text-lg leading-tight font-semibold tracking-tight">
          <Link
            href={`/sample/${snap.sample_sha256}`}
            className="break-all underline-offset-4 hover:underline focus-visible:underline"
            title={S.openReport}
          >
            {snap.sample_filename}
          </Link>
        </h1>
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-muted-foreground">
          <span>
            {run.execution_mode === "interactive" ? strings.report.modeInteractive : strings.report.modeBatch}
          </span>
          <span aria-hidden>·</span>
          <span>{OS_PROFILES[run.os_profile] ?? run.os_profile}</span>
          <span aria-hidden>·</span>
          <span className={cn("inline-flex items-center gap-1", realInternet && "text-suspicious")}>
            {realInternet && <GlobeIcon className="size-3.5" aria-hidden />}
            {RUN_NETWORKS[run.network_mode] ?? run.network_mode}
            {realInternet && <span className="sr-only">({strings.shell.realInternetWarning})</span>}
          </span>
          <span aria-hidden>·</span>
          <span className="font-mono text-xs">{S.runLabel(run.id.slice(0, 8))}</span>
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
        <SessionClock snap={snap} phase={phase} capeEnabled={health?.cape_enabled} />

        <div className="flex flex-wrap items-center gap-2">
          {controllable && (
            <>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline" size="sm" disabled={busy !== null} aria-label={S.extendLabel}>
                    {busy === "extend" ? <Spinner /> : <TimerResetIcon />} {S.extend}
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuLabel>{S.extendLabel}</DropdownMenuLabel>
                  {EXTEND_OPTIONS.map((sec) => (
                    <DropdownMenuItem
                      key={sec}
                      onSelect={() =>
                        void act("extend", "extend", { extra_seconds: sec }, S.extended(formatExtend(sec)))
                      }
                    >
                      {S.extendBy(formatExtend(sec))}
                    </DropdownMenuItem>
                  ))}
                </DropdownMenuContent>
              </DropdownMenu>
              {phase !== "overtime" && (
                <Button variant="outline" size="sm" disabled={busy !== null} onClick={() => setConfirm("reboot")}>
                  {busy === "reboot" ? <Spinner /> : <RotateCcwIcon />} {S.reboot}
                </Button>
              )}
              <Button variant="destructive" size="sm" disabled={busy !== null} onClick={() => setConfirm("stop")}>
                {busy === "stop" ? <Spinner /> : <SquareIcon className="fill-current" />} {S.stop}
              </Button>
            </>
          )}

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" className="size-8" aria-label={S.more}>
                {busy === "export" || busy === "cape" ? <Spinner /> : <EllipsisIcon />}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-64">
              <DropdownMenuItem onSelect={() => void exportBundle()}>
                <DownloadIcon />
                <span className="grid">
                  {S.exportBundle}
                  <span className="text-xs text-muted-foreground">{S.exportBundleHint}</span>
                </span>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={onOpenDetails}>
                <InfoIcon /> {S.runDetails}
              </DropdownMenuItem>
              {canSyncCape && (
                <DropdownMenuItem onSelect={() => void syncCape()}>
                  <RefreshCwIcon /> {S.syncCape}
                </DropdownMenuItem>
              )}
              {onLayout && (
                <DropdownMenuSub>
                  <DropdownMenuSubTrigger>
                    <LayoutPanelLeftIcon /> {S.layout}
                  </DropdownMenuSubTrigger>
                  <DropdownMenuSubContent className="w-60">
                    <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
                      {S.layoutHint}
                    </DropdownMenuLabel>
                    {LAYOUT_ORDER.map((key) => (
                      <DropdownMenuItem key={key} onSelect={() => onLayout(key)}>
                        {LAYOUT_PRESETS[key].label}
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuSubContent>
                </DropdownMenuSub>
              )}
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <Link href={`/sample/${snap.sample_sha256}`}>
                  <FileTextIcon /> {S.openReport}
                </Link>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      <AlertDialog open={confirm !== null} onOpenChange={(open) => !open && setConfirm(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{confirm === "stop" ? S.stopTitle : S.rebootTitle}</AlertDialogTitle>
            <AlertDialogDescription>{confirm === "stop" ? S.stopBody : S.rebootBody}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{strings.actions.cancel}</AlertDialogCancel>
            <AlertDialogAction
              variant={confirm === "stop" ? "destructive" : "default"}
              onClick={() =>
                confirm === "stop"
                  ? void act("stop", "stop", undefined, S.stopped)
                  : void act("reboot", "reboot", undefined, S.rebootSent)
              }
            >
              {confirm === "stop" ? S.stopConfirm : S.rebootConfirm}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Panel>
  );
}

function LinkIndicator({ link, phase }: { link: LinkState; phase: SessionPhase }) {
  const replay = phase === "finished" || phase === "failed";
  let status: StatusKind = "idle";
  let label: string = S.linkReplay;
  let hint: string = S.linkHintReplay;
  if (!replay) {
    if (link === "live") {
      status = "live";
      label = S.linkLive;
      hint = S.linkHintLive;
    } else if (link === "connecting") {
      status = "connecting";
      label = S.linkConnecting;
      hint = S.linkHintDown;
    } else {
      status = link === "offline" ? "down" : "warning";
      label = link === "offline" ? S.linkOffline : S.linkReconnecting;
      hint = S.linkHintDown;
    }
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          tabIndex={0}
          className="rounded-full border border-glass-border px-2 py-0.5 outline-none focus-visible:ring-2 focus-visible:ring-ring"
          data-testid="link-state"
          data-state={replay ? "replay" : link}
        >
          <StatusDot status={status} label={label} pulse={!replay && link === "live"} />
        </span>
      </TooltipTrigger>
      <TooltipContent>{hint}</TooltipContent>
    </Tooltip>
  );
}

/** Countdown for live sessions; a status line for everything else. */
function SessionClock({
  snap,
  phase,
  capeEnabled,
}: {
  snap: CockpitSnapshot;
  phase: SessionPhase;
  capeEnabled?: boolean;
}) {
  // Only the clock re-renders every second, not the whole cockpit.
  const now = useNow(phase === "live" || phase === "starting");
  const { run } = snap;
  const left = phase === "overtime" ? 0 : secondsLeft(run, now);
  const total = Math.max(1, run.duration_sec || 1);
  const warn = phase === "live" && left !== null && left <= 60;

  // Announce only threshold crossings, never every tick.
  const announcement = phase === "overtime" ? S.timeUp : warn ? S.lessThanMinute : "";

  if (phase === "live" || phase === "overtime" || phase === "starting") {
    const pct = phase === "overtime" ? 0 : left === null ? 100 : Math.min(100, (left / total) * 100);
    return (
      <div className="grid min-w-44 gap-1.5" data-testid="session-clock" data-phase={phase}>
        <div className="flex items-baseline justify-between gap-3">
          <span
            className={cn(
              "flex items-center gap-1.5 text-xs",
              phase === "overtime" || warn ? "text-suspicious" : "text-muted-foreground",
            )}
          >
            {phase === "overtime" || warn ? (
              <ClockAlertIcon className="size-3.5" aria-hidden />
            ) : (
              <TimerIcon className="size-3.5" aria-hidden />
            )}
            {phase === "overtime" ? S.timeUp : phase === "starting" ? S.starting : S.timeLeft}
          </span>
          <span
            role="timer"
            aria-label={S.timeLeft}
            className={cn(
              "font-mono text-2xl leading-none font-medium tabular-nums",
              (phase === "overtime" || warn) && "text-suspicious",
            )}
          >
            {left === null ? "—" : formatCountdown(left)}
          </span>
        </div>
        <div className="h-1 overflow-hidden rounded-full bg-white/[0.06]" aria-hidden>
          <div
            className={cn(
              "h-full rounded-full transition-[width] duration-1000 ease-linear",
              warn || phase === "overtime" ? "bg-suspicious" : "bg-primary",
            )}
            style={{ width: `${pct}%` }}
          />
        </div>
        {phase === "overtime" && <span className="max-w-56 text-xs text-muted-foreground">{S.timeUpHint}</span>}
        <span className="sr-only" aria-live="polite">
          {announcement}
        </span>
      </div>
    );
  }

  let title: string = S.finished;
  let detail: string | undefined;
  if (phase === "finished") {
    const started = apiTime(run.started_at);
    const finished = apiTime(run.finished_at);
    detail =
      Number.isFinite(started) && Number.isFinite(finished)
        ? S.ranFor(formatDuration((finished - started) / 1000))
        : undefined;
  } else if (phase === "failed") {
    title = S.failed;
  } else {
    title = S.batchRun;
    detail = capeEnabled === false ? S.batchRecorded : S.batchWaiting;
  }
  return (
    <div className="grid gap-0.5 text-right" data-testid="session-clock" data-phase={phase}>
      <span className={cn("text-sm font-medium", phase === "failed" && "text-malicious")}>{title}</span>
      {detail && <span className="text-xs text-muted-foreground">{detail}</span>}
    </div>
  );
}
