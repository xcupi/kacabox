"use client";

import * as React from "react";

import { CopyableValue } from "@/components/kb";
import { RunStatus } from "@/components/report/runs-tab";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { strings } from "@/content/strings";
import type { AnalysisRun } from "@/lib/api";
import { ACTION_OPTIONS, LOCALE_OPTIONS, optionLabel, START_OPTIONS } from "@/lib/detonation";
import { formatDateTime, formatDuration } from "@/lib/format";
import { OS_PROFILES, RUN_NETWORKS } from "@/lib/report";

const S = strings.cockpit;
const D = strings.detonation;

const TOGGLES: Array<[string, string]> = [
  ["auto_confirm_uac", D.autoConfirmUac],
  ["elevate_privileges", D.elevatePrivileges],
  ["change_extension_to_valid", D.fixExtension],
  ["enable_script_logging", D.scriptLogging],
  ["enable_ssl_mitm", D.sslMitm],
  ["capture_memory_dump", D.memoryDump],
  ["record_video_mp4", D.recordVideo],
];

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}

/** Everything known about the run: lifecycle, configuration (config_json) and host messages. */
export function RunDetailsSheet({
  run,
  open,
  onOpenChange,
}: {
  run: AnalysisRun;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const contentRef = React.useRef<HTMLDivElement>(null);
  const config = (run.config_json ?? {}) as Record<string, unknown>;
  const summary = (run.summary_json ?? {}) as Record<string, unknown>;
  const message = typeof summary.message === "string" ? summary.message : null;
  const kvm = summary.kvm_launch as { ok?: boolean; stderr?: string; dry_run?: boolean } | null | undefined;
  const capeTask = run.cape_task_id ?? (summary.cape_task_id as string | number | null | undefined);
  const overrides: Array<[string, string]> = [];
  if (typeof config.custom_filename === "string" && config.custom_filename)
    overrides.push([D.customFilename, config.custom_filename]);
  if (typeof config.custom_cmdline === "string" && config.custom_cmdline)
    overrides.push([D.customCmdline, config.custom_cmdline]);
  if (typeof config.document_password === "string" && config.document_password)
    overrides.push([D.documentPassword, S.set]);
  if (typeof config.custom_utc_datetime === "string" && config.custom_utc_datetime)
    overrides.push([D.guestClock, config.custom_utc_datetime]);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        ref={contentRef}
        className="w-full overflow-y-auto outline-none sm:max-w-md"
        // Focus the panel itself: the first focusable (a copy button) would pop its tooltip on open.
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          contentRef.current?.focus();
        }}
      >
        <SheetHeader>
          <SheetTitle>{S.detailsTitle}</SheetTitle>
          <SheetDescription>{S.detailsDescription}</SheetDescription>
        </SheetHeader>

        <div className="grid gap-6 px-4 pb-6">
          <CopyableValue label={S.runId} value={run.id} truncate={{ head: 13, tail: 8 }} />

          <dl className="grid grid-cols-[minmax(0,12rem)_minmax(0,1fr)] gap-x-3 gap-y-2 text-sm">
            <Row label={S.status}>
              <RunStatus status={run.status} />
            </Row>
            <Row label={S.mode}>{run.execution_mode === "interactive" ? D.modeInteractiveTitle : D.modeBatchTitle}</Row>
            <Row label={S.guest}>{OS_PROFILES[run.os_profile] ?? run.os_profile}</Row>
            <Row label={S.networkMode}>{RUN_NETWORKS[run.network_mode] ?? run.network_mode}</Row>
            <Row label={S.runtime}>{formatDuration(run.duration_sec)}</Row>
            <Row label={S.startedAt}>{formatDateTime(run.started_at)}</Row>
            {run.expires_at && <Row label={S.expiresAt}>{formatDateTime(run.expires_at)}</Row>}
            {run.finished_at && <Row label={S.finishedAt}>{formatDateTime(run.finished_at)}</Row>}
            {run.submitted_by && <Row label={S.submittedBy}>{run.submitted_by}</Row>}
            {run.vnc_port ? <Row label={S.vncPort}>{run.vnc_port}</Row> : null}
            {capeTask !== null && capeTask !== undefined && <Row label={S.capeTask}>{String(capeTask)}</Row>}
            {message && <Row label={S.message}>{message}</Row>}
          </dl>

          <section aria-labelledby="run-options" className="grid gap-2">
            <h3 id="run-options" className="text-sm font-semibold">
              {S.options}
            </h3>
            <dl className="grid grid-cols-[minmax(0,12rem)_minmax(0,1fr)] gap-x-3 gap-y-2 text-sm">
              <Row label={D.actionScript}>{optionLabel(ACTION_OPTIONS, config.action_script)}</Row>
              <Row label={D.startFrom}>{optionLabel(START_OPTIONS, config.start_directory)}</Row>
              <Row label={D.osLocale}>{optionLabel(LOCALE_OPTIONS, config.os_locale)}</Row>
              {TOGGLES.filter(([key]) => key in config).map(([key, label]) => (
                <Row key={key} label={label}>
                  {config[key] ? S.on : S.off}
                </Row>
              ))}
            </dl>
          </section>

          {overrides.length > 0 && (
            <section aria-labelledby="run-overrides" className="grid gap-2">
              <h3 id="run-overrides" className="text-sm font-semibold">
                {S.overrides}
              </h3>
              <dl className="grid gap-x-3 gap-y-1.5 text-sm">
                {overrides.map(([label, value]) => (
                  <div key={label} className="grid gap-0.5">
                    <dt className="text-muted-foreground">{label}</dt>
                    <dd className="font-mono text-xs break-all">{value}</dd>
                  </div>
                ))}
              </dl>
            </section>
          )}

          {(run.error_message || (kvm && kvm.ok === false && kvm.stderr)) && (
            <section aria-labelledby="run-host" className="grid gap-2">
              <h3 id="run-host" className="text-sm font-semibold">
                {S.hostDetails}
              </h3>
              <pre className="max-h-48 overflow-auto rounded-md border border-glass-border bg-black/30 p-2 font-mono text-xs whitespace-pre-wrap">
                {run.error_message || kvm?.stderr}
              </pre>
            </section>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
