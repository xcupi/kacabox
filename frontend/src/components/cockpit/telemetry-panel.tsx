"use client";

import * as React from "react";
import { ActivityIcon, CheckIcon, ChevronDownIcon, CopyIcon, SearchIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { SeverityIcon } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import { copyToClipboard } from "@/lib/clipboard";
import { cn } from "@/lib/utils";

import { COLUMNS, formatClock, processLabel, rowSearchText } from "./format";
import { telemetryRows, type CockpitSnapshot, type LiveEvent, type TelemetryKind } from "./types";

const S = strings.cockpit;
export const TELEMETRY_KINDS: TelemetryKind[] = [
  "detections",
  "http",
  "connections",
  "dns",
  "files",
  "registry",
  "debug",
];
const MAX_ROWS = 500;

interface TelemetryPanelProps {
  snap: CockpitSnapshot;
  tab: TelemetryKind;
  onTab: (kind: TelemetryKind) => void;
  onlyImportant: boolean;
  onOnlyImportant: (value: boolean) => void;
  /** Show only events of this process (set from the process tree). */
  pid: number | null;
  pidName?: string;
  onClearPid: () => void;
  /** New rows keep the table scrolled to the bottom while the session runs. */
  follow: boolean;
  reloading: boolean;
  className?: string;
}

/** Live telemetry by type: detections, HTTP, connections, DNS, files, registry and debug output. */
export function TelemetryPanel({
  snap,
  tab,
  onTab,
  onlyImportant,
  onOnlyImportant,
  pid,
  pidName,
  onClearPid,
  follow,
  reloading,
  className,
}: TelemetryPanelProps) {
  const [query, setQuery] = React.useState("");

  const rowsFor = React.useCallback(
    (kind: TelemetryKind) => {
      const rows = telemetryRows(snap, kind);
      return pid === null ? rows : rows.filter((ev) => ev.pid === pid);
    },
    [snap, pid],
  );

  return (
    <section
      aria-label={S.telemetry}
      className={cn("glass flex min-h-0 flex-col overflow-hidden rounded-xl border border-glass-border", className)}
    >
      <Tabs value={tab} onValueChange={(v) => onTab(v as TelemetryKind)} className="flex min-h-0 flex-1 flex-col gap-0">
        <div className="flex flex-wrap items-center justify-between gap-x-3 border-b border-glass-border pr-3">
          <div className="min-w-0 overflow-x-auto">
            <TabsList variant="line" className="h-auto gap-0 p-0" aria-label={S.telemetry}>
              {TELEMETRY_KINDS.map((kind) => {
                const count = rowsFor(kind).length;
                return (
                  <TabsTrigger
                    key={kind}
                    value={kind}
                    className="h-10 flex-none rounded-none px-3 after:bg-primary group-data-[orientation=horizontal]/tabs:after:bottom-0 data-[state=active]:text-foreground"
                  >
                    {S.tabs[kind]}
                    <span
                      className={cn(
                        "rounded-full px-1.5 font-mono text-[11px] leading-4 tabular-nums",
                        kind === "detections" && count > 0
                          ? "bg-malicious/15 text-malicious"
                          : "bg-white/[0.06] text-muted-foreground",
                      )}
                    >
                      {count}
                    </span>
                  </TabsTrigger>
                );
              })}
            </TabsList>
          </div>

          <div className="flex flex-wrap items-center gap-2 py-1.5 pl-3">
            {pid !== null && (
              <span className="inline-flex h-7 items-center gap-1 rounded-full border border-primary/40 bg-primary/10 pr-1 pl-2.5 text-xs text-primary">
                <span className="max-w-48 truncate font-mono">{S.pidFilter(pid, pidName ?? "?")}</span>
                <button
                  type="button"
                  onClick={onClearPid}
                  aria-label={S.clearPidFilter}
                  className="rounded-full p-0.5 outline-none hover:bg-primary/20 focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <XIcon className="size-3.5" aria-hidden />
                </button>
              </span>
            )}
            <div className="relative">
              <SearchIcon
                className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
                aria-hidden
              />
              <Input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={S.filterRows}
                aria-label={S.filterRows}
                className="h-8 w-44 pl-8 text-sm"
              />
            </div>
            <Tooltip>
              <TooltipTrigger asChild>
                <div className="flex items-center gap-2">
                  <Switch id="cockpit-important" checked={onlyImportant} onCheckedChange={onOnlyImportant} />
                  <Label htmlFor="cockpit-important" className="text-xs font-normal whitespace-nowrap">
                    {S.importantOnly}
                  </Label>
                </div>
              </TooltipTrigger>
              <TooltipContent>{S.importantOnlyHint}</TooltipContent>
            </Tooltip>
          </div>
        </div>

        {TELEMETRY_KINDS.map((kind) => (
          <TabsContent
            key={kind}
            value={kind}
            className={cn("flex min-h-0 flex-1 flex-col transition-opacity", reloading && "opacity-60")}
          >
            <EventTable
              kind={kind}
              rows={rowsFor(kind)}
              query={query}
              follow={follow}
              emptyHint={onlyImportant ? S.emptyImportantHint : undefined}
            />
          </TabsContent>
        ))}
      </Tabs>
    </section>
  );
}

function EventTable({
  kind,
  rows,
  query,
  follow,
  emptyHint,
}: {
  kind: TelemetryKind;
  rows: LiveEvent[];
  query: string;
  follow: boolean;
  emptyHint?: string;
}) {
  const columns = COLUMNS[kind];
  const q = query.trim().toLowerCase();
  const filtered = React.useMemo(
    () => (q ? rows.filter((ev) => rowSearchText(kind, ev).includes(q)) : rows),
    [rows, q, kind],
  );
  const shown = filtered.length > MAX_ROWS ? filtered.slice(-MAX_ROWS) : filtered;
  const [open, setOpen] = React.useState<Set<string>>(() => new Set());

  // Rows that arrived since the last render get a short highlight.
  const seen = React.useRef<Set<string> | null>(null);
  const fresh = React.useMemo(() => {
    const prev = seen.current;
    if (!prev) return new Set<string>();
    return new Set(shown.filter((ev) => !prev.has(ev.id)).map((ev) => ev.id));
  }, [shown]);
  React.useEffect(() => {
    seen.current = new Set(rows.map((ev) => ev.id));
  }, [rows]);

  // Follow mode: stay pinned to the newest row unless the analyst scrolled up.
  const scroller = React.useRef<HTMLDivElement>(null);
  const atBottom = React.useRef(true);
  React.useLayoutEffect(() => {
    const el = scroller.current;
    if (el && follow && atBottom.current) el.scrollTop = el.scrollHeight;
  }, [shown.length, follow]);

  function toggle(id: string) {
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  if (rows.length === 0 || filtered.length === 0) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-1.5 p-8 text-center">
        <ActivityIcon className="size-5 text-muted-foreground" aria-hidden />
        <p className="text-sm font-medium">{rows.length === 0 ? S.empty[kind] : S.emptyFiltered}</p>
        {rows.length === 0 && emptyHint && <p className="max-w-sm text-xs text-muted-foreground">{emptyHint}</p>}
      </div>
    );
  }

  return (
    <div
      ref={scroller}
      onScroll={(e) => {
        const el = e.currentTarget;
        atBottom.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 24;
      }}
      className="min-h-0 flex-1 overflow-auto"
      data-testid={`telemetry-${kind}`}
    >
      {filtered.length > shown.length && (
        <p className="border-b border-glass-border px-3 py-1.5 text-xs text-muted-foreground">
          {S.rowsCapped(shown.length, filtered.length)}
        </p>
      )}
      <table className="w-full min-w-max text-sm">
        <thead className="sticky top-0 z-10 bg-popover/95 text-left text-xs text-muted-foreground backdrop-blur">
          <tr className="border-b border-glass-border">
            <th scope="col" className="w-8 py-2 pl-3 font-medium">
              <span className="sr-only">{S.colSeverity}</span>
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              {S.colTime}
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              {S.colProcess}
            </th>
            {columns.map((c) => (
              <th key={c.key} scope="col" className="py-2 pr-4 font-medium">
                {c.label}
              </th>
            ))}
            <th scope="col" className="w-10 py-2 pr-2">
              <span className="sr-only">{S.eventDetails}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {shown.map((ev) => {
            const expanded = open.has(ev.id);
            const sev = ev.severity === "malicious" || ev.severity === "suspicious" ? ev.severity : "info";
            return (
              <React.Fragment key={ev.id}>
                <tr
                  onClick={() => toggle(ev.id)}
                  className={cn(
                    "cursor-pointer border-b border-glass-border/60 align-top hover:bg-white/[0.03]",
                    sev === "malicious" && "shadow-[inset_2px_0_0_var(--color-malicious)]",
                    sev === "suspicious" && "shadow-[inset_2px_0_0_var(--color-suspicious)]",
                    fresh.has(ev.id) && "kb-row-new",
                    expanded && "bg-white/[0.03]",
                  )}
                >
                  <td className="py-2 pl-3">
                    <SeverityIcon severity={ev.severity} label className="size-3.5" />
                  </td>
                  <td className="py-2 pr-4 font-mono text-xs whitespace-nowrap text-muted-foreground tabular-nums">
                    {formatClock(ev.timeshift_ms)}
                  </td>
                  <td className="py-2 pr-4">
                    <div className="max-w-48 truncate" title={processLabel(ev)}>
                      {processLabel(ev) ?? <span className="text-muted-foreground">—</span>}
                    </div>
                  </td>
                  {columns.map((c) => {
                    const value = c.get(ev.payload ?? {}, ev);
                    return (
                      <td key={c.key} className={cn("py-2 pr-4", c.className)}>
                        <div
                          className={cn("max-w-[32rem] truncate", c.mono && "font-mono text-[12.5px]")}
                          title={value}
                        >
                          {value ?? <span className="text-muted-foreground">—</span>}
                        </div>
                      </td>
                    );
                  })}
                  <td className="py-1.5 pr-2 text-right">
                    <button
                      type="button"
                      aria-expanded={expanded}
                      aria-label={S.toggleEvent}
                      onClick={(e) => {
                        e.stopPropagation();
                        toggle(ev.id);
                      }}
                      className="rounded-md p-1 text-muted-foreground outline-none hover:bg-white/[0.06] hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <ChevronDownIcon
                        className={cn("size-4 transition-transform", expanded && "rotate-180")}
                        aria-hidden
                      />
                    </button>
                  </td>
                </tr>
                {expanded && (
                  <tr className="border-b border-glass-border/60 bg-white/[0.02]">
                    <td colSpan={columns.length + 4} className="px-3 py-3">
                      <EventDetails ev={ev} />
                    </td>
                  </tr>
                )}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function EventDetails({ ev }: { ev: LiveEvent }) {
  const entries = Object.entries(ev.payload ?? {});
  const meta: Array<[string, string]> = [
    ["event_type", ev.event_type],
    ["severity", ev.severity],
    ["importance", ev.is_important ? S.important : S.routine],
  ];
  if (ev.pid !== null && ev.pid !== undefined) meta.push(["pid", String(ev.pid)]);
  if (ev.ppid !== null && ev.ppid !== undefined) meta.push(["ppid", String(ev.ppid)]);
  if (ev.process_name) meta.push(["process", ev.process_name]);
  const json = JSON.stringify(ev, null, 2);

  return (
    <div className="grid max-w-5xl gap-3">
      <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-[10rem_minmax(0,1fr)]">
        {[
          ...meta,
          ...entries.map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)] as [string, string]),
        ].map(([k, v]) => (
          <React.Fragment key={k}>
            <dt className="font-mono text-muted-foreground">{k}</dt>
            <dd className="font-mono break-all whitespace-pre-wrap">{v}</dd>
          </React.Fragment>
        ))}
      </dl>
      <div>
        <CopyJsonButton json={json} />
      </div>
    </div>
  );
}

function CopyJsonButton({ json }: { json: string }) {
  const [copied, setCopied] = React.useState(false);
  React.useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(t);
  }, [copied]);
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={async () => {
        if (await copyToClipboard(json)) setCopied(true);
        else toast.error(strings.errors.generic);
      }}
    >
      {copied ? <CheckIcon /> : <CopyIcon />} {copied ? strings.actions.copied : S.copyJson}
    </Button>
  );
}
