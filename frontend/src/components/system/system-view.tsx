"use client";

import * as React from "react";
import {
  ChevronDownIcon,
  CircleAlertIcon,
  CircleCheckIcon,
  RefreshCwIcon,
  RotateCwIcon,
  ServerCrashIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader, StatusDot } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { refreshPublicHealth, usePublicHealth } from "@/hooks/use-public-health";
import { API_BASE, apiFetch, type IntegrationsHealth, type YaraStats } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import { cn } from "@/lib/utils";

import { HealthCard, HealthCardSkeleton } from "./health-card";
import {
  PROBE_SLOTS,
  probeItems,
  publicItems,
  STATE_DOT,
  tally,
  yaraFailures,
  type HealthGroup,
  type HealthItem,
} from "./health-model";

const S = strings.system;
const GROUPS: HealthGroup[] = ["sandbox", "detection", "intel"];

interface ProbeState {
  data: IntegrationsHealth | null;
  error: string | null;
  running: boolean;
  checkedAt: number | null;
  durationMs: number | null;
}

/**
 * System health: the public GET /health (instant) plus the live probes of
 * GET /api/v1/integrations/health, which can take a few seconds because each
 * connector is contacted from the API server. Admins can hot-reload YARA.
 */
export function SystemView() {
  const { isAdmin } = useSession();
  const { health, offline } = usePublicHealth();
  const [probe, setProbe] = React.useState<ProbeState>({
    data: null,
    error: null,
    running: true,
    checkedAt: null,
    durationMs: null,
  });
  const [reloading, setReloading] = React.useState(false);
  const runId = React.useRef(0);

  const run = React.useCallback(async () => {
    const id = ++runId.current;
    const started = performance.now();
    setProbe((p) => ({ ...p, running: true, error: null }));
    void refreshPublicHealth();
    try {
      const data = await apiFetch<IntegrationsHealth>("/api/v1/integrations/health");
      if (id !== runId.current) return;
      setProbe({ data, error: null, running: false, checkedAt: Date.now(), durationMs: performance.now() - started });
    } catch (err) {
      if (id !== runId.current) return;
      setProbe((p) => ({
        ...p,
        running: false,
        error: err instanceof Error ? err.message : strings.errors.generic,
      }));
    }
  }, []);

  React.useEffect(() => {
    void run();
  }, [run]);

  async function reloadYara() {
    setReloading(true);
    try {
      const stats = await apiFetch<YaraStats>("/api/v1/integrations/reload-yara", { method: "POST" });
      setProbe((p) => (p.data ? { ...p, data: { ...p.data, yara: stats } } : p));
      if (stats.compile_errors.length > 0) toast.warning(S.reloadedWithErrors(yaraFailures(stats)));
      else toast.success(S.reloaded(stats.rule_file_count));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setReloading(false);
    }
  }

  const items: HealthItem[] = [
    ...publicItems(health, offline, API_BASE),
    ...(probe.data ? probeItems(probe.data, (iso) => formatDateTime(iso)) : []),
  ];
  const counts = tally(items);
  const showSkeletons = !probe.data && probe.running;

  return (
    <div className="grid gap-6">
      <PageHeader
        title={S.title}
        description={S.description}
        actions={
          <Button variant="outline" onClick={() => void run()} disabled={probe.running}>
            {probe.running ? <Spinner /> : <RefreshCwIcon />}
            {probe.running ? S.checking : S.checkAgain}
          </Button>
        }
      />

      <Summary counts={counts} probe={probe} />

      {probe.error && !probe.data && (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-malicious/30 bg-malicious/[0.06] p-4 text-sm">
          <ServerCrashIcon className="size-4 text-malicious" aria-hidden />
          <span className="flex-1">
            {S.loadError} <span className="text-muted-foreground">{probe.error}</span>
          </span>
          <Button variant="outline" size="sm" onClick={() => void run()}>
            <RotateCwIcon /> {strings.actions.retry}
          </Button>
        </div>
      )}

      {GROUPS.map((group) => {
        const groupItems = items.filter((i) => i.group === group);
        const pending = showSkeletons ? PROBE_SLOTS.filter((slot) => slot.group === group) : [];
        if (groupItems.length === 0 && pending.length === 0) return null;
        return (
          <section key={group} aria-labelledby={`health-${group}`} className="grid gap-3">
            <h2 id={`health-${group}`} className="text-sm font-semibold tracking-tight text-muted-foreground">
              {S.groups[group]}
            </h2>
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {groupItems.map((item) =>
                item.id === "yara" ? (
                  <HealthCard
                    key={item.id}
                    item={item}
                    actions={
                      isAdmin ? (
                        <Button variant="outline" size="sm" onClick={() => void reloadYara()} disabled={reloading}>
                          {reloading ? <Spinner /> : <RotateCwIcon />} {reloading ? S.reloading : S.reload}
                        </Button>
                      ) : (
                        <span className="text-xs text-muted-foreground">{S.adminOnlyReload}</span>
                      )
                    }
                  >
                    <RuleFiles
                      files={probe.data?.yara?.rule_files ?? []}
                      total={probe.data?.yara?.rule_file_count ?? 0}
                    />
                  </HealthCard>
                ) : (
                  <HealthCard key={item.id} item={item} />
                ),
              )}
              {pending.map((slot) => (
                <HealthCardSkeleton key={slot.id} name={slot.name} role={slot.role} />
              ))}
            </div>
          </section>
        );
      })}

      <p className="text-xs text-muted-foreground">{S.configNote}</p>
    </div>
  );
}

function Summary({ counts, probe }: { counts: Record<"ok" | "warn" | "down" | "off", number>; probe: ProbeState }) {
  const failed = !!probe.error && !probe.data;
  const tone = failed || counts.down > 0 ? "down" : counts.warn > 0 ? "warn" : "ok";
  const title = failed
    ? S.loadError
    : counts.down > 0
      ? S.summaryDown(counts.down)
      : counts.warn > 0
        ? S.summaryWarn(counts.warn)
        : S.summaryAllOk;
  const Icon = tone === "down" ? CircleAlertIcon : tone === "warn" ? TriangleAlertIcon : CircleCheckIcon;
  const checked =
    probe.checkedAt !== null && probe.durationMs !== null
      ? S.checkedAt(
          new Intl.DateTimeFormat("en-GB", {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
            hour12: false,
          }).format(probe.checkedAt),
          probe.durationMs < 1000 ? `${Math.round(probe.durationMs)} ms` : `${(probe.durationMs / 1000).toFixed(1)} s`,
        )
      : null;

  return (
    <section
      aria-label={S.title}
      aria-busy={probe.running}
      className={cn(
        "glass flex flex-col gap-3 rounded-xl border p-4 sm:flex-row sm:items-center sm:justify-between",
        tone === "down" ? "border-malicious/35" : tone === "warn" ? "border-suspicious/30" : "border-clean/25",
      )}
      data-testid="health-summary"
      data-tone={probe.running && !probe.checkedAt ? "checking" : tone}
    >
      <div className="flex items-start gap-3">
        {probe.running && !probe.checkedAt ? (
          <Spinner className="mt-0.5 size-5 text-primary" />
        ) : (
          <Icon
            className={cn(
              "mt-0.5 size-5 shrink-0",
              tone === "down" ? "text-malicious" : tone === "warn" ? "text-suspicious" : "text-clean",
            )}
            aria-hidden
          />
        )}
        <div className="grid gap-0.5">
          <p className="font-medium" aria-live="polite">
            {probe.running && !probe.checkedAt ? S.checking : title}
          </p>
          <p className="text-xs text-muted-foreground">{probe.running ? S.checkingNote : checked}</p>
        </div>
      </div>
      <ul className="flex flex-wrap gap-x-4 gap-y-1.5" aria-label={S.title}>
        {(
          [
            ["ok", S.countOk],
            ["warn", S.countWarn],
            ["down", S.countDown],
            ["off", S.countOff],
          ] as const
        ).map(([state, label]) => (
          <li key={state} className="flex items-center gap-1.5 text-sm">
            <StatusDot status={STATE_DOT[state]} pulse={false} />
            <span className="font-mono font-medium tabular-nums">{counts[state]}</span>
            <span className="text-muted-foreground">{label}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function RuleFiles({ files, total }: { files: string[]; total: number }) {
  const [open, setOpen] = React.useState(false);
  if (files.length === 0) return null;
  return (
    <div className="grid gap-1.5">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-fit items-center gap-1 rounded text-xs text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
      >
        <ChevronDownIcon className={cn("size-3.5 transition-transform", open && "rotate-180")} aria-hidden />
        {open ? S.hideRuleFiles : S.showRuleFiles(total)}
      </button>
      {open && (
        <ul className="max-h-40 overflow-auto rounded-md border border-glass-border bg-black/20 px-2.5 py-1.5 font-mono text-xs">
          {files.map((f) => (
            <li key={f} className="truncate py-0.5" title={f}>
              {f}
            </li>
          ))}
          {total > files.length && <li className="py-0.5 text-muted-foreground">+{total - files.length}</li>}
        </ul>
      )}
    </div>
  );
}
