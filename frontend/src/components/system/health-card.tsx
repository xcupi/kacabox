"use client";

import * as React from "react";
import {
  CircleCheckIcon,
  CircleXIcon,
  CpuIcon,
  DatabaseIcon,
  GlobeIcon,
  HourglassIcon,
  InfoIcon,
  PackageIcon,
  ScanSearchIcon,
  ServerIcon,
  Share2Icon,
  ShieldCheckIcon,
  TriangleAlertIcon,
  WaypointsIcon,
} from "lucide-react";

import { Panel, StatusDot } from "@/components/kb";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import { cn } from "@/lib/utils";

import { STATE_DOT, type HealthItem } from "./health-model";

const S = strings.system;

const ICONS: Record<string, React.ElementType> = {
  api: ServerIcon,
  egress: GlobeIcon,
  queue: HourglassIcon,
  kvm: CpuIcon,
  cape: PackageIcon,
  yara: ScanSearchIcon,
  clamav: ShieldCheckIcon,
  opencti: WaypointsIcon,
  misp: Share2Icon,
  elk: DatabaseIcon,
};

/** Env var names and paths in hints render as code. */
function withCode(text: string): React.ReactNode {
  const parts = text.split(/([A-Z][A-Z0-9]*_[A-Z0-9_]+(?:=[a-z0-9]+)?|\/dev\/kvm|\*\.yara?)/g);
  return parts.map((part, i) =>
    i % 2 === 1 ? (
      <code key={i} className="rounded bg-white/[0.06] px-1 py-px font-mono text-[11px] text-foreground">
        {part}
      </code>
    ) : (
      <React.Fragment key={i}>{part}</React.Fragment>
    ),
  );
}

interface HealthCardProps {
  item: HealthItem;
  /** Extra controls (YARA reload). */
  actions?: React.ReactNode;
  /** Extra content under the facts (YARA rule files). */
  children?: React.ReactNode;
}

export function HealthCard({ item, actions, children }: HealthCardProps) {
  const Icon = ICONS[item.id] ?? ServerIcon;
  const egressRisk = item.id === "egress" && item.hint === strings.shell.realInternetWarning;
  return (
    <Panel
      className={cn(
        "gap-3 p-4",
        item.state === "down" && "border-malicious/35",
        item.state === "warn" && "border-suspicious/30",
      )}
      data-testid={`health-${item.id}`}
      data-state={item.state}
    >
      <header className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-glass-border bg-white/[0.03]">
            <Icon className="size-4 text-muted-foreground" aria-hidden />
          </span>
          <div className="min-w-0">
            <h3 className="truncate text-sm font-semibold">{item.name}</h3>
            <p className="truncate text-xs text-muted-foreground">{item.role}</p>
          </div>
        </div>
        <StatusDot status={STATE_DOT[item.state]} label={item.label} pulse={false} className="shrink-0 pt-1" />
      </header>

      <p className="text-sm">{item.summary}</p>

      {item.checks && (
        <ul className="grid gap-1 text-sm">
          {item.checks.map((c) => (
            <li key={c.label} className="flex min-w-0 items-center gap-2">
              {c.ok ? (
                <CircleCheckIcon className="size-3.5 shrink-0 text-clean" aria-label={S.found} />
              ) : (
                <CircleXIcon className="size-3.5 shrink-0 text-muted-foreground" aria-label={S.missing} />
              )}
              <span className={cn("shrink-0", !c.ok && "text-muted-foreground")}>{c.label}</span>
              {c.detail && (
                <span className="truncate font-mono text-[11px] text-muted-foreground" title={c.detail}>
                  {c.detail}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}

      {item.facts && item.facts.length > 0 && (
        <dl className="grid grid-cols-[minmax(0,8rem)_minmax(0,1fr)] gap-x-3 gap-y-1 text-sm">
          {item.facts.map((f) => (
            <React.Fragment key={f.label}>
              <dt className="truncate text-muted-foreground">{f.label}</dt>
              <dd className={cn("min-w-0 break-all", f.mono && "font-mono text-xs leading-5")}>{f.value}</dd>
            </React.Fragment>
          ))}
        </dl>
      )}

      {item.detail && (
        <details className="group rounded-md border border-glass-border bg-black/20">
          <summary className="cursor-pointer px-2.5 py-1.5 text-xs text-muted-foreground outline-none select-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring">
            {S.errorDetails}
          </summary>
          <pre className="max-h-40 overflow-auto border-t border-glass-border px-2.5 py-2 font-mono text-xs break-all whitespace-pre-wrap text-malicious/90">
            {item.detail}
          </pre>
        </details>
      )}

      {children}

      {item.hint && (
        <p
          className={cn(
            "mt-auto flex gap-1.5 text-xs",
            egressRisk
              ? "rounded-md border border-suspicious/30 bg-suspicious/10 px-2 py-1.5 text-suspicious"
              : "text-muted-foreground",
          )}
        >
          {egressRisk ? (
            <TriangleAlertIcon className="mt-px size-3.5 shrink-0" aria-hidden />
          ) : (
            <InfoIcon className="mt-px size-3.5 shrink-0" aria-hidden />
          )}
          <span>{withCode(item.hint)}</span>
        </p>
      )}

      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </Panel>
  );
}

export function HealthCardSkeleton({ name, role }: { name: string; role: string }) {
  return (
    <Panel className="gap-3 p-4" aria-busy="true">
      <header className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold">{name}</h3>
          <p className="text-xs text-muted-foreground">{role}</p>
        </div>
        <StatusDot status="connecting" label={S.checking} className="pt-1" />
      </header>
      <Skeleton className="h-4 w-3/4" />
      <Skeleton className="h-4 w-1/2" />
    </Panel>
  );
}
