"use client";

import * as React from "react";
import {
  ChevronRightIcon,
  CpuIcon,
  FileIcon,
  GlobeIcon,
  KeyRoundIcon,
  SearchIcon,
  SquareTerminalIcon,
  XIcon,
} from "lucide-react";

import { CopyButton, SeverityIcon } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { strings } from "@/content/strings";
import { cn } from "@/lib/utils";

import { formatClock } from "./format";
import type { ProcessNode } from "./types";

const S = strings.cockpit;

interface Forest {
  roots: ProcessNode[];
  children: Map<number, ProcessNode[]>;
  byPid: Map<number, ProcessNode>;
}

/** Parent/child forest from pid/ppid. Orphans (parent not reported) become roots; cycles are broken. */
export function buildForest(processes: ProcessNode[]): Forest {
  const byPid = new Map<number, ProcessNode>();
  for (const p of processes) byPid.set(p.pid, p);
  const children = new Map<number, ProcessNode[]>();
  const roots: ProcessNode[] = [];
  for (const p of processes) {
    const parent = p.ppid !== null && p.ppid !== undefined && p.ppid !== p.pid ? byPid.get(p.ppid) : undefined;
    if (parent) {
      const list = children.get(parent.pid) ?? [];
      list.push(p);
      children.set(parent.pid, list);
    } else {
      roots.push(p);
    }
  }
  const order = (a: ProcessNode, b: ProcessNode) => a.start_ms - b.start_ms || a.pid - b.pid;
  for (const list of children.values()) list.sort(order);
  roots.sort(order);

  // A ppid cycle leaves its members unreachable from any root: promote one of each.
  const reached = new Set<number>();
  const mark = (p: ProcessNode) => {
    if (reached.has(p.pid)) return;
    reached.add(p.pid);
    for (const c of children.get(p.pid) ?? []) mark(c);
  };
  roots.forEach(mark);
  for (const p of [...processes].sort(order)) {
    if (!reached.has(p.pid)) {
      roots.push(p);
      mark(p);
    }
  }
  return { roots, children, byPid };
}

interface Row {
  proc: ProcessNode;
  depth: number;
  hasChildren: boolean;
  parentPid: number | null;
}

function flatten(forest: Forest, collapsed: Set<number>, visible: Set<number> | null): Row[] {
  const rows: Row[] = [];
  const visited = new Set<number>();
  const walk = (p: ProcessNode, depth: number, parentPid: number | null) => {
    if (visited.has(p.pid) || (visible && !visible.has(p.pid))) return;
    visited.add(p.pid);
    const kids = (forest.children.get(p.pid) ?? []).filter((k) => !visible || visible.has(k.pid));
    rows.push({ proc: p, depth, hasChildren: kids.length > 0, parentPid });
    if (visible || !collapsed.has(p.pid)) for (const k of kids) walk(k, depth + 1, p.pid);
  };
  for (const r of forest.roots) walk(r, 0, null);
  return rows;
}

interface ProcessTreeProps {
  processes: ProcessNode[];
  selectedPid: number | null;
  onSelect: (pid: number | null) => void;
  className?: string;
}

/** Keyboard-navigable process tree (WAI-ARIA tree pattern) with a filter. */
export function ProcessTree({ processes, selectedPid, onSelect, className }: ProcessTreeProps) {
  const [query, setQuery] = React.useState("");
  const [collapsed, setCollapsed] = React.useState<Set<number>>(() => new Set());
  const [focusPid, setFocusPid] = React.useState<number | null>(null);
  const treeRef = React.useRef<HTMLDivElement>(null);

  const forest = React.useMemo(() => buildForest(processes), [processes]);

  // With a filter: matches plus their ancestors, all expanded.
  const q = query.trim().toLowerCase();
  const visible = React.useMemo(() => {
    if (!q) return null;
    const set = new Set<number>();
    for (const p of processes) {
      if (p.name.toLowerCase().includes(q) || String(p.pid).includes(q) || p.cmdline.toLowerCase().includes(q)) {
        let cur: ProcessNode | undefined = p;
        const guard = new Set<number>();
        while (cur && !guard.has(cur.pid)) {
          guard.add(cur.pid);
          set.add(cur.pid);
          cur = cur.ppid !== null && cur.ppid !== undefined ? forest.byPid.get(cur.ppid) : undefined;
        }
      }
    }
    return set;
  }, [q, processes, forest]);

  const rows = React.useMemo(() => flatten(forest, collapsed, visible), [forest, collapsed, visible]);
  const activePid =
    focusPid !== null && rows.some((r) => r.proc.pid === focusPid)
      ? focusPid
      : selectedPid !== null && rows.some((r) => r.proc.pid === selectedPid)
        ? selectedPid
        : (rows[0]?.proc.pid ?? null);

  function focusRow(pid: number) {
    setFocusPid(pid);
    const find = () => treeRef.current?.querySelector<HTMLElement>(`[data-pid="${pid}"]`);
    const el = find();
    if (el) el.focus();
    else requestAnimationFrame(() => find()?.focus()); // row renders after an expand
  }

  function setOpen(pid: number, open: boolean) {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (open) next.delete(pid);
      else next.add(pid);
      return next;
    });
  }

  function onKeyDown(e: React.KeyboardEvent, index: number) {
    const row = rows[index];
    if (!row) return;
    const open = row.hasChildren && (visible !== null || !collapsed.has(row.proc.pid));
    switch (e.key) {
      case "ArrowDown":
        if (rows[index + 1]) focusRow(rows[index + 1].proc.pid);
        break;
      case "ArrowUp":
        if (rows[index - 1]) focusRow(rows[index - 1].proc.pid);
        break;
      case "Home":
        if (rows[0]) focusRow(rows[0].proc.pid);
        break;
      case "End":
        if (rows.length) focusRow(rows[rows.length - 1].proc.pid);
        break;
      case "ArrowRight":
        if (row.hasChildren && !open) setOpen(row.proc.pid, true);
        else if (open && rows[index + 1]) focusRow(rows[index + 1].proc.pid);
        break;
      case "ArrowLeft":
        if (open && visible === null) setOpen(row.proc.pid, false);
        else if (row.parentPid !== null) focusRow(row.parentPid);
        break;
      case "Enter":
      case " ":
        onSelect(row.proc.pid === selectedPid ? null : row.proc.pid);
        break;
      default:
        return;
    }
    e.preventDefault();
  }

  return (
    <section aria-labelledby="proc-title" className={cn("flex min-h-0 flex-col", className)}>
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 pt-3 pb-2">
        <h2 id="proc-title" className="flex shrink-0 items-center gap-2 text-sm font-semibold">
          <CpuIcon className="size-4 text-muted-foreground" aria-hidden /> {S.processes}
          <span className="font-mono text-xs font-normal text-muted-foreground tabular-nums">{processes.length}</span>
        </h2>
        {processes.length > 0 && (
          <div className="relative min-w-40 flex-1">
            <SearchIcon
              className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
              aria-hidden
            />
            <Input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={S.processFilterShort}
              aria-label={S.processFilter}
              className="h-8 pl-8 text-sm"
            />
          </div>
        )}
      </header>

      {processes.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-1 px-4 py-8 text-center">
          <SquareTerminalIcon className="size-5 text-muted-foreground" aria-hidden />
          <p className="text-sm font-medium">{S.noProcesses}</p>
          <p className="text-xs text-muted-foreground">{S.noProcessesHint}</p>
        </div>
      ) : rows.length === 0 ? (
        <p className="px-4 py-6 text-center text-sm text-muted-foreground">{S.noProcessMatch}</p>
      ) : (
        <div
          ref={treeRef}
          role="tree"
          aria-label={S.processTree}
          className="min-h-0 flex-1 overflow-auto px-2 pb-2"
          data-testid="process-tree"
        >
          {rows.map((row, index) => {
            const p = row.proc;
            const open = row.hasChildren && (visible !== null || !collapsed.has(p.pid));
            const selected = p.pid === selectedPid;
            const exited = p.exit_ms !== null && p.exit_ms !== undefined;
            return (
              <div
                key={p.pid}
                role="treeitem"
                aria-level={row.depth + 1}
                aria-expanded={row.hasChildren ? open : undefined}
                aria-selected={selected}
                tabIndex={p.pid === activePid ? 0 : -1}
                data-pid={p.pid}
                onClick={() => {
                  setFocusPid(p.pid);
                  onSelect(selected ? null : p.pid);
                }}
                onKeyDown={(e) => onKeyDown(e, index)}
                onFocus={() => setFocusPid(p.pid)}
                className={cn(
                  "group flex h-8 cursor-pointer items-center gap-1.5 rounded-md pr-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  selected ? "bg-primary/12 text-foreground" : "hover:bg-white/[0.04]",
                )}
                style={{ paddingLeft: `${0.25 + row.depth * 0.875}rem` }}
              >
                {row.hasChildren ? (
                  <button
                    type="button"
                    tabIndex={-1}
                    aria-hidden
                    onClick={(e) => {
                      e.stopPropagation();
                      if (visible === null) setOpen(p.pid, !open);
                    }}
                    className="flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground hover:text-foreground"
                  >
                    <ChevronRightIcon className={cn("size-3.5 transition-transform", open && "rotate-90")} />
                  </button>
                ) : (
                  <span className="size-5 shrink-0" aria-hidden />
                )}
                {p.severity === "malicious" || p.severity === "suspicious" ? (
                  <SeverityIcon severity={p.severity} label className="size-3.5" />
                ) : (
                  <SquareTerminalIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
                )}
                <span className={cn("min-w-0 truncate font-medium", exited && "text-muted-foreground")}>{p.name}</span>
                <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">{p.pid}</span>
                {p.badges.map((b) => (
                  <span
                    key={b}
                    className="shrink-0 rounded border border-glass-border px-1 font-mono text-[10px] leading-4 text-muted-foreground"
                  >
                    {b}
                  </span>
                ))}
                {exited && <span className="sr-only">({S.exited})</span>}
                <span className="ml-auto flex shrink-0 items-center gap-2 pl-2 font-mono text-[11px] text-muted-foreground tabular-nums">
                  <Count icon={FileIcon} n={p.counts.files} label={S.files} />
                  <Count icon={KeyRoundIcon} n={p.counts.registry} label={S.registry} />
                  <Count icon={GlobeIcon} n={p.counts.network} label={S.network} />
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

function Count({ icon: Icon, n, label }: { icon: React.ElementType; n: number; label: string }) {
  if (!n) return null;
  return (
    <span className="inline-flex items-center gap-0.5" title={`${n} ${label}`}>
      <Icon className="size-3" aria-hidden />
      {n}
      <span className="sr-only"> {label}</span>
    </span>
  );
}

interface ProcessDetailsProps {
  proc: ProcessNode;
  parent?: ProcessNode;
  /** Length of the session timeline in ms, for the lifetime bar. */
  spanMs: number;
  pidFilter: boolean;
  onPidFilter: (value: boolean) => void;
  onSelect: (pid: number | null) => void;
  onShowActivity: (kind: "files" | "registry" | "network") => void;
  className?: string;
}

export function ProcessDetails({
  proc,
  parent,
  spanMs,
  pidFilter,
  onPidFilter,
  onSelect,
  onShowActivity,
  className,
}: ProcessDetailsProps) {
  const exited = proc.exit_ms !== null && proc.exit_ms !== undefined;
  const span = Math.max(1, spanMs);
  const start = Math.min(100, (proc.start_ms / span) * 100);
  const end = Math.min(100, ((exited ? (proc.exit_ms as number) : span) / span) * 100);

  return (
    <section
      aria-labelledby="proc-details-title"
      className={cn("grid gap-3 border-t border-glass-border px-4 py-3", className)}
      data-testid="process-details"
    >
      <header className="flex items-start justify-between gap-2">
        <h3 id="proc-details-title" className="flex min-w-0 items-center gap-2 text-sm font-semibold">
          <SeverityIcon severity={proc.severity} label className="size-4" />
          <span className="truncate">{proc.name}</span>
          <span className="font-mono text-xs font-normal text-muted-foreground">PID {proc.pid}</span>
        </h3>
        <Button
          variant="ghost"
          size="icon"
          className="-mt-1 -mr-2 size-7"
          onClick={() => onSelect(null)}
          aria-label={S.closeProcess}
        >
          <XIcon />
        </Button>
      </header>

      <dl className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1 text-sm">
        <dt className="text-muted-foreground">{S.parent}</dt>
        <dd className="min-w-0 truncate">
          {parent ? (
            <button
              type="button"
              onClick={() => onSelect(parent.pid)}
              className="truncate text-primary underline-offset-4 outline-none hover:underline focus-visible:underline"
            >
              {parent.name} <span className="font-mono text-xs">({parent.pid})</span>
            </button>
          ) : proc.ppid !== null && proc.ppid !== undefined ? (
            <span className="font-mono text-xs">PID {proc.ppid}</span>
          ) : (
            "—"
          )}
        </dd>
        <dt className="text-muted-foreground">{S.user}</dt>
        <dd className="truncate">{proc.username || "—"}</dd>
        <dt className="text-muted-foreground">{S.integrity}</dt>
        <dd>{proc.integrity_level || "—"}</dd>
        <dt className="text-muted-foreground">{S.started}</dt>
        <dd className="font-mono text-xs leading-5 tabular-nums">{formatClock(proc.start_ms)}</dd>
        <dt className="text-muted-foreground">{S.ended}</dt>
        <dd className="font-mono text-xs leading-5 tabular-nums">
          {exited ? formatClock(proc.exit_ms) : <span className="font-sans text-sm text-clean">{S.running}</span>}
        </dd>
        {proc.threat_score > 0 && (
          <>
            <dt className="text-muted-foreground">{S.threatScore}</dt>
            <dd className="font-mono text-xs leading-5 tabular-nums">{proc.threat_score}/100</dd>
          </>
        )}
      </dl>

      <div className="relative h-1.5 rounded-full bg-white/[0.06]" aria-hidden>
        <div
          className="absolute inset-y-0 rounded-full bg-primary/70"
          style={{ left: `${start}%`, width: `${Math.max(1.5, end - start)}%` }}
        />
      </div>

      <div className="grid gap-1">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-muted-foreground">{S.commandLine}</span>
          {proc.cmdline && (
            <CopyButton value={proc.cmdline} label={`${strings.actions.copy} ${S.commandLine.toLowerCase()}`} />
          )}
        </div>
        <code className="max-h-28 overflow-auto rounded-md border border-glass-border bg-black/30 p-2 font-mono text-xs break-all whitespace-pre-wrap">
          {proc.cmdline || S.noCommandLine}
        </code>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {(
          [
            ["files", FileIcon, proc.counts.files, S.files],
            ["registry", KeyRoundIcon, proc.counts.registry, S.registry],
            ["network", GlobeIcon, proc.counts.network, S.network],
          ] as const
        ).map(([kind, Icon, n, label]) => (
          <Button
            key={kind}
            variant="outline"
            size="sm"
            className="h-7 gap-1.5 px-2 text-xs"
            disabled={n === 0}
            onClick={() => onShowActivity(kind)}
          >
            <Icon className="size-3.5" aria-hidden /> {S.showActivity(n, label)}
          </Button>
        ))}
      </div>

      <div className="flex items-center gap-2">
        <Switch id="proc-only" checked={pidFilter} onCheckedChange={onPidFilter} />
        <Label htmlFor="proc-only" className="text-xs font-normal">
          {S.onlyThisProcess}
        </Label>
      </div>
    </section>
  );
}
